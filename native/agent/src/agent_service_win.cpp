// CloudDesk instance agent - Windows service entry skeleton (also the Linux
// entry point when built with -DCLOUDDESK_PLATFORM_POSIX, see the #else block).
//
// NOT COMPILED IN THIS ENVIRONMENT (no C++ toolchain). The file documents the
// unattended-start contract of FR-23:
//
//   * the agent runs as a Windows service (automatic start) / systemd unit and
//     comes back after a reboot without re-pairing;
//   * instance ID and connection password persist outside the process (DPAPI /
//     key file), never on the command line;
//   * capture and injection go through include/screen_capture.h and
//     include/input_inject.h;
//   * the session loop talks to the session plane (WSS) and the engine bridge
//     (mirrors the Go engine package).

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "input_inject.h"
#include "screen_capture.h"

namespace {

// AgentConfig is loaded from the service configuration store (never hard-coded
// secrets). Fields mirror the Go session.Config subset the agent needs.
struct AgentConfig {
  std::string instance_id;
  std::string signaling_url;
  std::uint32_t capture_fps = 30;
};

// AgentRuntime owns the capture/injection backends and the service loop.
class AgentRuntime {
 public:
  explicit AgentRuntime(AgentConfig config) : config_(std::move(config)) {}

  // Start initialises backends; returns false when a platform backend is
  // missing so the service reports a clear failure instead of running blind.
  bool Start() {
    capturer_ = clouddesk::agent::CreateScreenCapturer();
    injector_ = clouddesk::agent::CreateInputInjector();
    if (!capturer_ || !injector_) {
      std::fprintf(stderr, "agent: capture/injection backend unavailable\n");
      return false;
    }
    if (!capturer_->Start(0, config_.capture_fps, [](const clouddesk::agent::ScreenCaptureFrame& frame) {
          // The real implementation forwards the frame to the engine media
          // session (NV12, borrowed buffer -> copied at the bridge).
          (void)frame;
        })) {
      std::fprintf(stderr, "agent: screen capture start failed\n");
      return false;
    }
    std::printf("agent: instance %s running (fps=%u)\n", config_.instance_id.c_str(), config_.capture_fps);
    return true;
  }

  // Run blocks until stop() is requested.
  void Run() {
    while (!stop_.load()) {
      // Session loop placeholder: the real loop owns the WSS client, decodes
      // input messages (proto input.go) and calls injector_->Send*; it also
      // pushes power notifications (proto/power.go) to the control side.
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
  }

  void Stop() {
    stop_.store(true);
    if (capturer_) {
      capturer_->Stop();
    }
  }

 private:
  AgentConfig config_;
  std::atomic<bool> stop_{false};
  std::unique_ptr<clouddesk::agent::ScreenCapturer> capturer_;
  clouddesk::agent::InputInjector* injector_ = nullptr;
};

}  // namespace

#ifdef CLOUDDESK_PLATFORM_WINDOWS

// Windows service glue (SCM). Kept explicit so the review can see the states
// the agent reports; the actual ServiceMain wiring lands with the C++ batch.
int main(int /*argc*/, char** /*argv*/) {
  AgentConfig config;
  config.instance_id = "inst-demo-001";
  config.signaling_url = "wss://127.0.0.1:8443/signal";

  AgentRuntime runtime(config);
  if (!runtime.Start()) {
    return 1;
  }
  // In the service build this call is replaced by StartServiceCtrlDispatcher and
  // SERVICE_STATUS transitions (START_PENDING -> RUNNING -> STOP_PENDING).
  runtime.Run();
  runtime.Stop();
  return 0;
}

#else

int main(int /*argc*/, char** /*argv*/) {
  AgentConfig config;
  config.instance_id = "inst-demo-001";
  config.signaling_url = "wss://127.0.0.1:8443/signal";

  AgentRuntime runtime(config);
  if (!runtime.Start()) {
    return 1;
  }
  // systemd sends SIGTERM; the unit file sets KillSignal=SIGTERM and the handler
  // below turns it into runtime.Stop() (the handler itself lands with the C++
  // batch; this skeleton only documents the contract).
  runtime.Run();
  runtime.Stop();
  return 0;
}

#endif
