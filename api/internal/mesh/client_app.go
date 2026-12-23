package mesh

// ClientApp is what a person needs to put a device of their own on the
// private network: the app to install and how to point it at this Rasputin
// (geekdojo/geekdojo-brain#1036). The api serves it, and no page holds a
// copy.
type ClientApp struct {
	// Name is the app's name in the phone and Mac app stores.
	Name string `json:"name"`
	// Install installs the app and joins, on Linux.
	Install string `json:"install"`
	// Server is the address the app joins at.
	Server string `json:"server"`
	// SignIn is the command that joins, on the platforms whose app can't be
	// given a server on its first use.
	SignIn ClientSignIn `json:"signIn"`
}

// ClientSignIn is the join command for each platform that needs one.
type ClientSignIn struct {
	Windows string `json:"windows"`
	Mac     string `json:"mac"`
}

// The app's name and commands, in this one place. Each command takes the
// server's address after it.
const (
	clientName    = "Tailscale"
	clientInstall = "curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up --login-server="
	clientWindows = "tailscale login --login-server="
	clientMac     = "/Applications/Tailscale.app/Contents/MacOS/Tailscale login --login-server="
)

// ClientApp is the app and its commands for this Rasputin, and false when
// nobody can join by signing in.
func (s *Service) ClientApp() (ClientApp, bool) {
	if s.cfg.SignInIssuer == "" || s.cfg.LoginServer == "" {
		return ClientApp{}, false
	}
	at := s.cfg.LoginServer
	return ClientApp{Name: clientName, Install: clientInstall + at, Server: at,
		SignIn: ClientSignIn{Windows: clientWindows + at, Mac: clientMac + at}}, true
}
