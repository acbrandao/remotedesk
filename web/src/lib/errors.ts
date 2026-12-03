// User-facing explanations for every failure category the gateway reports.
// Each has a plain title, an explanation and a concrete next step.

export interface Explained { title: string; message: string; action: string; retryable: boolean }

const table: Record<string, Explained> = {
  config_invalid: { title: 'Connection settings need attention', message: 'This connection is missing information or contains a value that cannot be used.', action: 'Edit the connection and check the highlighted settings.', retryable: false },
  dns_failure: { title: 'Hostname not found', message: 'The gateway could not resolve this hostname to an address.', action: 'Check the spelling of the hostname, or use the IP address instead.', retryable: true },
  destination_forbidden: { title: 'Destination not permitted', message: 'An administrator has not allowed connections to this address or port.', action: 'Ask your administrator to add the host or port to the allowed destinations.', retryable: false },
  host_unreachable: { title: 'Remote computer unreachable', message: 'Unable to reach the remote computer from the gateway.', action: 'Verify its IP address and that it is powered on and on the network.', retryable: true },
  connection_refused: { title: 'Connection refused', message: 'The remote computer rejected the connection.', action: 'Verify that SSH, RDP or VNC is running and listening on the configured port.', retryable: true },
  timeout: { title: 'Connection timed out', message: 'The remote computer did not respond within the connection timeout.', action: 'Check connectivity and firewall rules between the gateway and the computer.', retryable: true },
  auth_failed: { title: 'Login failed', message: 'The remote computer rejected the credentials.', action: 'Verify the username, password, domain or SSH key in the connection settings.', retryable: false },
  gateway_unavailable: { title: 'Gateway unavailable', message: 'The remote connection gateway is unavailable.', action: 'Check the RemoteDesk service and gateway health, or try again in a moment.', retryable: true },
  host_key: { title: 'Host identity could not be verified', message: 'The remote host identity could not be verified.', action: 'Review the security details before continuing. If the key changed unexpectedly, contact the system owner.', retryable: false },
  session_limit: { title: 'Session limit reached', message: 'You have reached the maximum number of simultaneous sessions.', action: 'Close another session and try again.', retryable: false },
  session_dropped: { title: 'Connection interrupted', message: 'The remote connection was interrupted.', action: 'You may retry the connection.', retryable: true },
  remote_closed: { title: 'Session ended', message: 'The remote session has ended.', action: 'Reconnect to start a new session.', retryable: true },
  protocol_error: { title: 'Session could not be negotiated', message: 'The remote service answered, but the session could not be set up.', action: 'Check the protocol settings (for RDP, the security mode) and credentials.', retryable: true },
  terminated: { title: 'Session terminated', message: 'This session was ended.', action: 'Reconnect to start a new session.', retryable: true },
  idle_timeout: { title: 'Disconnected for inactivity', message: 'The session was closed after the configured idle period.', action: 'Reconnect to continue.', retryable: true },
  cancelled: { title: 'Connection cancelled', message: 'The connection attempt was cancelled.', action: 'Connect again when ready.', retryable: true },
  websocket_failure: { title: 'Secure session could not be established', message: 'The browser could not establish its secure session with the RemoteDesk server.', action: 'Check the reverse proxy and its WebSocket support. If WebSockets are blocked, an administrator must permit them for this site.', retryable: true },
  app_unavailable: { title: 'RemoteDesk unavailable', message: 'The RemoteDesk server is not responding.', action: 'Check your network connection, or wait for the service to come back.', retryable: true },
  internal_error: { title: 'Unexpected error', message: 'Something went wrong while handling the connection.', action: 'Try again. If it persists, copy the diagnostics for your administrator.', retryable: true },
}

export function explain(category: string): Explained {
  return table[category] || table.internal_error
}
