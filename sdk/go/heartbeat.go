package wardfix

import (
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

// The heartbeat is one goroutine. It never keeps the process alive (Go ends when main returns), and a panic inside it is
// caught at its edge.

func (c *Client) startHeartbeat() {
	if c.heartbeat <= 0 {
		return
	}
	c.hbMu.Lock()
	defer c.hbMu.Unlock()
	if c.hbDone != nil {
		select {
		case <-c.hbDone:
		default:
			return // still running
		}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	c.hbStop, c.hbDone = stop, done
	go c.heartbeatLoop(stop, done)
}

// signalHeartbeat asks the heartbeat to end, without waiting.
func (c *Client) signalHeartbeat() (done chan struct{}) {
	c.hbMu.Lock()
	defer c.hbMu.Unlock()
	if c.hbStop != nil {
		select {
		case <-c.hbStop:
		default:
			close(c.hbStop)
		}
	}
	done = c.hbDone
	c.hbStop, c.hbDone = nil, nil
	return done
}

// stopHeartbeat ends the heartbeat and waits up to 2 s for it.
func (c *Client) stopHeartbeat() {
	if done := c.signalHeartbeat(); done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func stopped(stop chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

func (c *Client) heartbeatLoop(stop, done chan struct{}) {
	defer close(done)
	defer func() {
		if r := recover(); r != nil { // a mistake in here must not end the host program
			c.log.Error("wardfix: heartbeat failed", "type", fmt.Sprintf("%T", r))
		}
	}()
	interval := c.heartbeat.Seconds()
	failures, last := 0, core.Now()
	for {
		// A slightly random interval keeps thousands of programs from asking in the same second after an outage.
		wait := time.Duration(float64(c.heartbeat) * (0.9 + 0.2*rand.Float64()))
		select {
		case <-stop:
			return
		case <-time.After(wait):
		}
		if float64(core.Now()-last) > 2*interval+60 {
			failures = 0 // the computer slept: give the network time to come back
		}
		reason := c.beat()
		last = core.Now()
		if stopped(stop) {
			return // closed while the call was running
		}
		switch reason {
		case "":
			failures = 0
			continue
		case "again":
			failures++
			if failures < 3 {
				continue
			}
			switch c.OfflineStatus().Reason {
			case "expired":
				reason = "OFFLINE_EXPIRED"
			case "clock_turned_back":
				reason = "CLOCK_TURNED_BACK"
			default:
				reason = "NETWORK"
			}
		}
		c.invalid(stop, reason)
		return
	}
}

// beat: "" = fine, "again" = nobody answered and the pass does not help, anything else = access ended for this reason.
func (c *Client) beat() (reason string) {
	defer func() {
		if r := recover(); r != nil {
			c.log.Error("wardfix: heartbeat failed", "type", fmt.Sprintf("%T", r))
			reason = "again"
		}
	}()
	_, err := c.Check()
	switch e := err.(type) {
	case nil:
		return ""
	case *NetworkError:
		return "again"
	case *SDKError:
		return "again" // includes a mistake inside the SDK, caught by guard
	case *IntegrityError:
		return "IntegrityError"
	case *SessionExpiredError:
		return "SessionExpiredError"
	case *UpdateError:
		return "UpdateError"
	default:
		_ = e
	}
	if a, ok := AsAuthError(err); ok {
		switch {
		case a.Code == "RATE_LIMITED":
			return "" // asked too often (e.g. many users behind one address), not a verdict on the license
		case noVerdict[a.Code]:
			return "again"
		}
		return a.Code
	}
	return "again"
}

func (c *Client) invalid(stop chan struct{}, reason string) {
	c.lock()
	c.destroy()
	c.unlock()
	c.hbMu.Lock()
	if c.hbStop == stop {
		c.hbStop, c.hbDone = nil, nil // this goroutine ends here; a sign-in inside OnInvalid starts a new one
	}
	c.hbMu.Unlock()
	func() {
		defer func() {
			if r := recover(); r != nil { // the program's own handler; access stays withdrawn
				c.log.Error("wardfix: OnInvalid failed", "type", fmt.Sprintf("%T", r))
			}
		}()
		c.onInvalid(reason)
	}()
}
