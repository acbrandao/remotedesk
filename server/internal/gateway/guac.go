// Package gateway brokers remote sessions. RDP and VNC are executed by the
// Apache Guacamole daemon (guacd); this file implements only the small part
// of the Guacamole wire protocol needed to hand a connection to guacd and
// relay its instruction stream. SSH is carried by golang.org/x/crypto/ssh.
package gateway

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxInstruction = 4 << 20 // far above anything guacd emits; guards the buffer

var errMalformed = errors.New("malformed guacamole instruction")

// encodeInstruction renders one instruction: LENGTH.VALUE,LENGTH.VALUE;...
// Lengths count Unicode code points, as the protocol requires.
func encodeInstruction(elements ...string) []byte {
	var b strings.Builder
	for i, e := range elements {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(utf8.RuneCountInString(e)))
		b.WriteByte('.')
		b.WriteString(e)
	}
	b.WriteByte(';')
	return []byte(b.String())
}

// scanInstruction returns the byte length of the first complete instruction
// in buf (0 when more data is needed) and the bounds of its opcode.
func scanInstruction(buf []byte) (n, opStart, opEnd int, err error) {
	i, first := 0, true
	for {
		length, digits := 0, 0
		for {
			if i >= len(buf) {
				return 0, 0, 0, nil
			}
			c := buf[i]
			if c == '.' {
				i++
				break
			}
			if c < '0' || c > '9' || digits > 8 {
				return 0, 0, 0, errMalformed
			}
			length = length*10 + int(c-'0')
			digits++
			i++
		}
		if digits == 0 {
			return 0, 0, 0, errMalformed
		}
		start := i
		for count := 0; count < length; count++ {
			if i >= len(buf) {
				return 0, 0, 0, nil
			}
			switch c := buf[i]; {
			case c < 0x80:
				i++
			case c < 0xE0:
				i += 2
			case c < 0xF0:
				i += 3
			default:
				i += 4
			}
		}
		if i >= len(buf) {
			return 0, 0, 0, nil
		}
		if first {
			opStart, opEnd, first = start, i, false
		}
		switch buf[i] {
		case ',':
			i++
		case ';':
			return i + 1, opStart, opEnd, nil
		default:
			return 0, 0, 0, errMalformed
		}
	}
}

// parseInstruction splits one complete instruction into its elements.
func parseInstruction(instr []byte) []string {
	var out []string
	i := 0
	for i < len(instr) {
		dot := i
		for dot < len(instr) && instr[dot] != '.' {
			dot++
		}
		length, _ := strconv.Atoi(string(instr[i:dot]))
		i = dot + 1
		start := i
		for count := 0; count < length && i < len(instr); count++ {
			_, size := utf8.DecodeRune(instr[i:])
			i += size
		}
		out = append(out, string(instr[start:i]))
		i++ // separator
	}
	return out
}

// guacReader reads whole instructions from guacd, keeping any surplus bytes.
type guacReader struct {
	conn net.Conn
	buf  []byte
}

func (r *guacReader) fill() error {
	if len(r.buf) > maxInstruction {
		return errMalformed
	}
	tmp := make([]byte, 32*1024)
	n, err := r.conn.Read(tmp)
	r.buf = append(r.buf, tmp[:n]...)
	if n > 0 {
		return nil
	}
	return err
}

// next returns the elements of the next instruction (handshake use only).
func (r *guacReader) next() ([]string, error) {
	for {
		n, _, _, err := scanInstruction(r.buf)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			el := parseInstruction(r.buf[:n])
			r.buf = r.buf[n:]
			return el, nil
		}
		if err := r.fill(); err != nil {
			return nil, err
		}
	}
}

// clientInfo describes the browser's display and codec capabilities.
type clientInfo struct {
	Width, Height, DPI int
	Audio, Image       []string
	Timezone           string
}

// guacHandshake performs select/args/connect and returns guacd's connection id.
// params maps guacd argument names to values; unknown arguments are sent
// empty so guacd applies its defaults.
func guacHandshake(conn net.Conn, r *guacReader, protocol string, params map[string]string, ci clientInfo, timeout time.Duration) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer conn.SetDeadline(time.Time{})

	if _, err := conn.Write(encodeInstruction("select", protocol)); err != nil {
		return "", err
	}
	args, err := r.next()
	if err != nil {
		return "", err
	}
	if len(args) == 0 || args[0] != "args" {
		return "", guacError(args)
	}
	names := args[1:]
	values := make([]string, 0, len(names)+1)
	values = append(values, "connect")
	for _, name := range names {
		if strings.HasPrefix(name, "VERSION_") {
			// Negotiate the protocol version this client implementation speaks.
			values = append(values, "VERSION_1_5_0")
			continue
		}
		values = append(values, params[name])
	}
	var out []byte
	out = append(out, encodeInstruction("size", strconv.Itoa(ci.Width), strconv.Itoa(ci.Height), strconv.Itoa(ci.DPI))...)
	out = append(out, encodeInstruction(append([]string{"audio"}, ci.Audio...)...)...)
	out = append(out, encodeInstruction("video")...)
	out = append(out, encodeInstruction(append([]string{"image"}, ci.Image...)...)...)
	if ci.Timezone != "" {
		out = append(out, encodeInstruction("timezone", ci.Timezone)...)
	}
	out = append(out, encodeInstruction(values...)...)
	if _, err := conn.Write(out); err != nil {
		return "", err
	}
	ready, err := r.next()
	if err != nil {
		return "", err
	}
	if len(ready) < 2 || ready[0] != "ready" {
		return "", guacError(ready)
	}
	return ready[1], nil
}

// guacStatusError is an "error" instruction received from guacd.
type guacStatusError struct {
	Message string
	Code    int
}

func (e *guacStatusError) Error() string { return fmt.Sprintf("guacd error %d: %s", e.Code, e.Message) }

func guacError(el []string) error {
	if len(el) >= 3 && el[0] == "error" {
		code, _ := strconv.Atoi(el[2])
		return &guacStatusError{Message: el[1], Code: code}
	}
	if len(el) > 0 {
		return fmt.Errorf("unexpected %q instruction from guacd", el[0])
	}
	return errMalformed
}
