package hactl

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
	"os"
	"path/filepath"
	"time"
)

// A redeploy request is how the pairing commands (<product>-agent ha, as
// root) ask the API for the product's normal deployment: a node that
// joins or leaves a pair renders its files differently (the floating
// addresses move to /run, the services move into the active target, the NFs
// read their own MongoDB directly), and only the API deploys. The API takes
// the request when it starts in normal mode, deploys the plan in force and
// reports in the status file; the command waits for that report.
// The files are named after the product (/var/lib/<product>/...).
var (
	RedeployRequestFile string
	RedeployStatusFile  string
)

func init() {
	hanode.OnConfigure(func(p hanode.Product) {
		RedeployRequestFile = "/var/lib/" + p.Name + "/ha-redeploy.json"
		RedeployStatusFile = "/var/lib/" + p.Name + "/ha-redeploy.status.json"
		ControlSocket = hanode.RunDir + "/control.sock"
	})
}

// RedeployRequest is the request file.
type RedeployRequest struct {
	ID        string    `json:"id"`
	Reason    string    `json:"reason"`
	Requested time.Time `json:"requested"`
}

// Redeploy states.
const (
	RedeployStarted = "started" // the deployment job runs
	RedeployDone    = "done"    // deployed (or nothing was ever deployed)
	RedeployFailed  = "failed"  // the deployment did not start or failed
)

// RedeployStatus is the API's report on a request.
type RedeployStatus struct {
	ID      string    `json:"id"`
	State   string    `json:"state"`
	JobID   uint64    `json:"job_id,omitempty"`
	Detail  string    `json:"detail,omitempty"`
	Error   string    `json:"error,omitempty"`
	Updated time.Time `json:"updated"`
}

// ReadRedeployRequest reads a pending request (ok false: none).
func ReadRedeployRequest(path string) (RedeployRequest, bool, error) {
	var r RedeployRequest
	ok, err := readJSON(path, &r)
	return r, ok, err
}

// ReadRedeployStatus reads the last report (ok false: none).
func ReadRedeployStatus(path string) (RedeployStatus, bool, error) {
	var s RedeployStatus
	ok, err := readJSON(path, &s)
	return s, ok, err
}

// WriteRedeployStatus writes a report atomically (mode 0644).
func WriteRedeployStatus(path string, s RedeployStatus) error {
	return WriteJSON(path, s, 0o644)
}

func readJSON(path string, v any) (bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

// WriteJSON writes v to path atomically with mode.
func WriteJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
