// guacamole-common-js ships without TypeScript types; the parts used are
// wrapped in workspace/GuacView.tsx.
declare module 'guacamole-common-js' {
  const Guacamole: any
  export default Guacamole
}
