// CloudDesk instance agent - input injection platform abstraction.
//
// The agent injects keyboard/mouse events received on the unreliable stream
// into the local desktop session. Platform backends to implement (skeleton
// only, no implementation in this batch):
//   * Windows: SendInput (user session) / WinSta0 for the login screen (FR-23);
//   * Linux:   XTest (X11) / uinput or libei (headless / Wayland).
//
// Wire contract: this header uses the same key codes and modifier bitmask as
// the Go `proto` package (proto/input.go):
//   ModCtrl=1 ModShift=2 ModAlt=4 ModMeta=8; button left=1 right=2 middle=3.

#ifndef CLOUDDESK_AGENT_INPUT_INJECT_H_
#define CLOUDDESK_AGENT_INPUT_INJECT_H_

#include <cstdint>

namespace clouddesk {
namespace agent {

// Modifier bitmask, mirrored from proto.Mod*.
enum Modifier : std::uint16_t {
  kModCtrl = 1u << 0,
  kModShift = 1u << 1,
  kModAlt = 1u << 2,
  kModMeta = 1u << 3,
};

// Mouse buttons, mirrored from proto.Button*.
enum MouseButton : std::uint8_t {
  kButtonLeft = 1,
  kButtonRight = 2,
  kButtonMiddle = 3,
};

// InputInjector is the platform injection abstraction. Every method reports
// success so the agent can surface failures in the session log instead of
// silently dropping input (read-only mode relies on the same call path).
class InputInjector {
 public:
  virtual ~InputInjector() = default;

  // Key press (down=true) or release with the active modifier bitmask.
  virtual bool SendKey(std::uint32_t key_code, std::uint16_t modifiers, bool down) = 0;

  // Absolute pointer move in virtual-desktop coordinates.
  virtual bool SendMouseMove(std::int32_t x, std::int32_t y) = 0;

  // Mouse button press/release at the current position.
  virtual bool SendMouseButton(MouseButton button, bool down) = 0;

  // Wheel scroll in steps (positive = down/right).
  virtual bool SendMouseWheel(std::int32_t delta_x, std::int32_t delta_y) = 0;

  // Read-only switch (FR-09): when disabled every injection call becomes a
  // no-op and the caller must report the read-only state to the control side.
  virtual void SetReadOnly(bool read_only) = 0;
  virtual bool ReadOnly() const = 0;
};

// CreateInputInjector returns the platform implementation, or nullptr when the
// platform backend is not available.
InputInjector* CreateInputInjector();

}  // namespace agent
}  // namespace clouddesk

#endif  // CLOUDDESK_AGENT_INPUT_INJECT_H_
