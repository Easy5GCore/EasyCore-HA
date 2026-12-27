package oscfg

// Cmd is one command a plan runs (no shell: argv).
type Cmd struct {
	Argv []string `json:"argv"`
}
