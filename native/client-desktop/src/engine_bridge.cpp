// CloudDesk desktop control client - bridge stub implementation.
//
// In the packaged build this file is replaced by the real minirtc binding:
//   minirtc_init / minirtc_connect_peer / minirtc_open_media / minirtc_send_frame
//   minirtc_* callbacks are translated into the C++ functors declared in
//   engine_bridge.h.
//
// Keeping a stub implementation here means the client skeleton stays
// self-consistent (it links and the control flow can be reviewed) even though
// the environment has no C++ toolchain and no minirtc SDK. Every failure path
// returns an error instead of pretending success.

#include "engine_bridge.h"

#include <utility>

namespace clouddesk {
namespace engine {

namespace {

// StubMediaSession records what the UI asked for; no bytes leave the process.
class StubMediaSession final : public MediaSession {
 public:
  explicit StubMediaSession(Codec codec) : codec_(codec) {}

  bool SendVideoFrame(const Nv12Frame& frame) override {
    last_frame_ = frame;
    ++frames_sent_;
    return true;
  }

  bool SendAudioFrame(const PcmFrame& frame) override {
    if (frame.data.empty() || frame.sample_rate != kAudioSampleRateHz) {
      return false;  // the 48 kHz / 10 ms contract is enforced at the bridge
    }
    ++audio_frames_sent_;
    return true;
  }

  void OnVideoFrame(VideoHandler handler) override { video_handler_ = std::move(handler); }
  void OnAudioFrame(AudioHandler handler) override { audio_handler_ = std::move(handler); }
  bool RequestKeyframe() override { return !closed_; }
  Codec NegotiatedCodec() const override { return codec_; }

  void Close(const std::string& /*reason*/) override { closed_ = true; }

  std::size_t frames_sent() const { return frames_sent_; }
  std::size_t audio_frames_sent() const { return audio_frames_sent_; }

 private:
  Codec codec_;
  bool closed_ = false;
  std::size_t frames_sent_ = 0;
  std::size_t audio_frames_sent_ = 0;
  Nv12Frame last_frame_;
  VideoHandler video_handler_;
  AudioHandler audio_handler_;
};

// StubStream echoes payloads back to the registered handler (loopback).
class StubStream final : public Stream {
 public:
  explicit StubStream(bool reliable) : reliable_(reliable) {}

  bool Send(const std::vector<std::uint8_t>& payload) override {
    if (closed_) {
      return false;
    }
    if (handler_) {
      handler_(payload);
    }
    return true;
  }

  void OnMessage(MessageHandler handler) override { handler_ = std::move(handler); }
  bool reliable() const override { return reliable_; }

  void Close() { closed_ = true; }

 private:
  bool reliable_;
  bool closed_ = false;
  MessageHandler handler_;
};

}  // namespace

struct Bridge::Impl {
  EngineConfig config;
  bool initialized = false;
  bool shut_down = false;
  std::string peer_id;
  StubMediaSession* media = nullptr;
  StubStream* reliable_stream = nullptr;
  StubStream* unreliable_stream = nullptr;

  ~Impl() {
    delete media;
    delete reliable_stream;
    delete unreliable_stream;
  }
};

Bridge::Bridge() : impl_(new Impl()) {}

Bridge::~Bridge() {
  Shutdown();
  delete impl_;
}

bool Bridge::Init(const EngineConfig& config) {
  if (impl_->shut_down) {
    return false;  // mirrors the Go stub: init after shutdown is rejected
  }
  impl_->config = config;
  impl_->initialized = true;
  return true;
}

bool Bridge::ConnectPeer(const std::string& peer_id) {
  if (!impl_->initialized || impl_->shut_down || peer_id.empty()) {
    return false;
  }
  impl_->peer_id = peer_id;
  return true;
}

MediaSession* Bridge::OpenMediaSession(const std::string& peer_id) {
  if (!impl_->initialized || impl_->shut_down || peer_id != impl_->peer_id) {
    return nullptr;
  }
  if (impl_->media == nullptr) {
    impl_->media = new StubMediaSession(impl_->config.video_codec);
  }
  return impl_->media;
}

Stream* Bridge::OpenStream(const std::string& peer_id, bool reliable) {
  if (!impl_->initialized || impl_->shut_down || peer_id != impl_->peer_id) {
    return nullptr;
  }
  if (reliable) {
    if (impl_->reliable_stream == nullptr) {
      impl_->reliable_stream = new StubStream(true);
    }
    return impl_->reliable_stream;
  }
  if (impl_->unreliable_stream == nullptr) {
    impl_->unreliable_stream = new StubStream(false);
  }
  return impl_->unreliable_stream;
}

void Bridge::Shutdown() {
  if (impl_ == nullptr || impl_->shut_down) {
    return;
  }
  impl_->shut_down = true;
  impl_->initialized = false;
  if (impl_->media != nullptr) {
    impl_->media->Close("shutdown");
  }
}

}  // namespace engine
}  // namespace clouddesk
