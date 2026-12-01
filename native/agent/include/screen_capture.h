// CloudDesk instance agent - screen capture platform abstraction.
//
// The agent captures the desktop and feeds NV12 frames into the engine bridge.
// Platform backends to implement (skeleton only, no implementation in this
// batch):
//   * Windows: DXGI Desktop Duplication (preferred) or GDI BitBlt fallback;
//   * Linux:   X11 SHM / PipeWire (Wayland) capture.
//
// Contract (mirrors engine.Nv12Frame): width and height are even, the Y plane
// is width*height bytes and the UV plane is width*height/2 interleaved bytes.
// The capturer must honour a "keyframe / full frame" request from the control
// side (screenshot, FR-07).

#ifndef CLOUDDESK_AGENT_SCREEN_CAPTURE_H_
#define CLOUDDESK_AGENT_SCREEN_CAPTURE_H_

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

namespace clouddesk {
namespace agent {

// ScreenCaptureFrame is one captured NV12 frame (borrowed buffers; the sink
// must copy before returning).
struct ScreenCaptureFrame {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::int64_t timestamp_us = 0;
  std::vector<std::uint8_t> y_plane;
  std::vector<std::uint8_t> uv_plane;
};

// FrameSink receives captured frames (wired to the engine media session).
using FrameSink = std::function<void(const ScreenCaptureFrame&)>;

// ScreenCapturer is the platform capture abstraction.
class ScreenCapturer {
 public:
  virtual ~ScreenCapturer() = default;

  // Enumerate displays; index 0 is the primary display.
  virtual std::uint32_t DisplayCount() const = 0;

  // Start capture on the given display at the given frame rate (fps).
  virtual bool Start(std::uint32_t display_index, std::uint32_t fps, FrameSink sink) = 0;

  // Stop capture; safe to call multiple times.
  virtual void Stop() = 0;

  // Force the next capture to be a full (key) frame; used by screenshots.
  virtual void RequestKeyFrame() = 0;
};

// CreateScreenCapturer returns the platform implementation, or nullptr when
// the platform backend is not available.
std::unique_ptr<ScreenCapturer> CreateScreenCapturer();

}  // namespace agent
}  // namespace clouddesk

#endif  // CLOUDDESK_AGENT_SCREEN_CAPTURE_H_
