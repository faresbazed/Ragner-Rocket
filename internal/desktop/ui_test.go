package desktop

import (
	"os"
	"strings"
	"testing"
)

// The dashboard polls its local API once a second. While the Windows tunnel
// swaps routes a fetch can fail briefly; the UI must retry before showing
// "App unavailable" / "Offline", and still show them after sustained failures.
func TestDashboardRetriesTransientStatusBlips(t *testing.T) {
	data, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)
	start := strings.Index(app, "async function refresh()")
	if start < 0 {
		t.Fatal("refresh() not found")
	}
	body := app[start:]
	if end := strings.Index(body, "\nform.onsubmit"); end > 0 {
		body = body[:end]
	}
	gate := strings.Index(body, "statusFailures < 3")
	if gate < 0 {
		t.Fatal("refresh() must wait for consecutive failures before declaring the app lost")
	}
	blip := strings.Index(body[gate:], "delay = 350")
	lost := strings.Index(body, "state = 'lost'")
	if blip < 0 {
		t.Fatal("transient failure must schedule a quick retry")
	}
	if lost < 0 || lost < gate {
		t.Fatal("sustained failures must still show the lost state")
	}
	for _, want := range []string{"'App unavailable'", "'Offline'", "Cannot reach the local app"} {
		if !strings.Contains(body, want) {
			t.Errorf("lost-state message %s missing", want)
		}
	}
	if !strings.Contains(body, "e instanceof TypeError") && !strings.Contains(body, "failure instanceof TypeError") {
		t.Error("network and timeout errors must be recognised as transient")
	}
	if !strings.Contains(body, "Dashboard error: ") {
		t.Error("render errors must show their own message, not the offline state")
	}
}

// A render error is not a network error: the second status poll with session
// lanes used to overwrite the stored DOM rows with lane data and throw, which
// the polling catch reported as "Cannot reach the local app" on Windows and
// Android right after connecting.
func TestDashboardKeepsLaneRowsAndInlineIcons(t *testing.T) {
	data, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)
	if strings.Contains(app, "laneRows.set(lane.id, lane)") {
		t.Fatal("laneRows must store the DOM row, not the lane statistics object")
	}
	if !strings.Contains(app, "laneRows.set(id, row)") && !strings.Contains(app, "laneRows.set(lane.id, row)") {
		t.Fatal("laneRows must store the DOM row")
	}
	if strings.Contains(app, "icons.svg#") {
		t.Fatal("icons must be inline SVG paths; external <use href> does not render in Android WebView")
	}
	if !strings.Contains(app, "const ICONS = {") {
		t.Fatal("inline icon table missing")
	}
	// Locale digits such as ٤٤٣ in a number input must still parse as integers.
	for _, want := range []string{"function toInt(", "toInt($('serverPort').value", "toInt($('sessions').value", "toInt($('sshPort').value"} {
		if !strings.Contains(app, want) {
			t.Errorf("numeric input parsing must use toInt: %s missing", want)
		}
	}
}
