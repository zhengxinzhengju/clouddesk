package mgmt

import (
	"sync"
	"testing"
	"time"
)

func TestRegisterGetListRemove(t *testing.T) {
	reg := NewInstanceRegistry()
	inst1, err := reg.Register("desk-1")
	if err != nil {
		t.Fatalf("Register#1 failed: %v", err)
	}
	inst2, err := reg.Register("desk-2")
	if err != nil {
		t.Fatalf("Register#2 failed: %v", err)
	}
	if inst1.ID == inst2.ID || len(inst1.ID) != 32 {
		t.Errorf("instance IDs not unique or malformed: %q vs %q", inst1.ID, inst2.ID)
	}

	got, err := reg.Get(inst1.ID)
	if err != nil || got != inst1 {
		t.Fatalf("Get returned %v, %v", got, err)
	}
	if _, err := reg.Get("bogus"); err == nil {
		t.Error("Get of unknown ID should fail")
	}

	list := reg.List()
	if len(list) != 2 {
		t.Fatalf("List returned %d entries, want 2", len(list))
	}
	// Registrations can share a timestamp (clock resolution), so the list is
	// ordered by CreatedAt then ID; assert content, not a fixed order.
	names := map[string]bool{}
	for _, view := range list {
		names[view.Name] = true
	}
	if !names["desk-1"] || !names["desk-2"] {
		t.Errorf("List names = %v, want desk-1 and desk-2", names)
	}
	if list[0].State != StateOff {
		t.Errorf("fresh instance state = %s, want OFF", list[0].State)
	}
	if list[0].StateChangedAt.IsZero() {
		t.Error("StateChangedAt not populated")
	}

	if err := reg.Remove(inst1.ID); err != nil {
		t.Fatalf("Remove failed: %v", err)
	}
	if len(reg.List()) != 1 {
		t.Fatalf("after Remove, %d entries remain, want 1", len(reg.List()))
	}
	if err := reg.Remove(inst1.ID); err == nil {
		t.Error("double Remove should fail")
	}
}

func TestRegisterValidation(t *testing.T) {
	reg := NewInstanceRegistry()
	if _, err := reg.Register(""); err == nil {
		t.Error("empty name should be rejected")
	}
}

func TestInstanceStateThroughRegistry(t *testing.T) {
	reg := NewInstanceRegistry()
	inst, _ := reg.Register("desk-1")
	listenerFired := make(chan InstanceState, 3)
	inst.OnStateChange(func(_, to InstanceState, _ time.Time) {
		listenerFired <- to
	})
	_ = inst.ApplyStateEvent(EventPowerOn)
	_ = inst.ApplyStateEvent(EventAgentReady)

	if got := <-listenerFired; got != StateBooting {
		t.Errorf("first listener event = %s, want BOOTING", got)
	}
	if got := <-listenerFired; got != StateReady {
		t.Errorf("second listener event = %s, want READY", got)
	}
	views := reg.List()
	if views[0].State != StateReady {
		t.Errorf("registry view state = %s, want READY", views[0].State)
	}
}

func TestConcurrentRegisterListGet(t *testing.T) {
	reg := NewInstanceRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := reg.Register("desk"); err != nil {
				t.Errorf("concurrent Register failed: %v", err)
			}
			_ = reg.List()
			for _, v := range reg.List() {
				_, _ = reg.Get(v.ID)
			}
		}()
	}
	wg.Wait()
	if got := len(reg.List()); got != 16 {
		t.Fatalf("registered %d instances, want 16", got)
	}
}
