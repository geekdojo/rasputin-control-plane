package radius

// DisableWarning is the one warning RADIUS gives (Bryce, 2026-12-20: "The
// ONLY warning we should give is when a user goes to disable an already
// running RADIUS"). Identity 9.6 (geekdojo/geekdojo-brain#1047) shows it
// before an administrator disables RADIUS, and only while RADIUS is enabled.
// Nothing on the server asks for a confirmation.
const DisableWarning = "Disabling RADIUS will disable login capabilities for any service currently pointing to this RADIUS server."
