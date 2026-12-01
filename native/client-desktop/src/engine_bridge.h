// CloudDesk desktop control client - engine anti-corruption bridge.
//
// This header is the C++ mirror of the Go `engine` package (batch A):
//
//   Go Engine         <-> clouddesk::engine::Bridge
//   Go MediaSession   <-> clouddesk::engine::MediaSession
//   Go ReliableStream <-> clouddesk::engine::Stream (reliable = true)
//   Go UnreliableStream <-> clouddesk::engine::Stream (reliable = false)
//
// Rules (architecture RK-08):
//   * business code includes ONLY this header, never a minirtc header;
//   * signatures stay aligned with engine/engine.go: Init, ConnectPeer,
//     OpenMediaSession, OpenReliableStream, OpenUnreliableStream, Shutdown;
//   * NV12 frames and 48 kHz / 10 ms PCM frames are the fixed media contract.

#ifndef CLOUDDESK_ENGINE_BRIDGE_H_
#define CLOUDDESK_ENGINE_BRIDGE_H_

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace clouddesk {
namespace engine {

// Video codec identifiers, same values as the Go CodecType enum.
enum class Codec : std::uint8_t { kH265 = 1, kH264 = 2, kAV1 = 3 };

// Audio contract (mirrors engine.AudioSampleRateHz / AudioFrameBytes).
constexpr std::uint32_t kAudioSampleRateHz = 48000;
constexpr std::uint16_t kAudioSamplesPerFrame = 480;  // 10 ms at 48 kHz
constexpr std::size_t kAudioFrameBytes = 960;         // 16-bit mono

// Engine configuration; TURN credentials are short-lived and issued by the
// session plane (never persisted).
struct EngineConfig {
  std::string signaling_url;
  std::string turn_uri;
  std::string turn_user;
  std::string turn_credential;
  Codec video_codec = Codec::kH265;
  std::uint32_t max_bitrate_kbps = 15000;
};

// One NV12 video frame. Planes are borrowed: the bridge copies what it needs
// before SendVideoFrame returns.
struct Nv12Frame {
  std::uint32_t width = 0;
  std::uint32_t height = 0;
  std::int64_t timestamp_us = 0;
  std::vector<std::uint8_t> y_plane;
  std::vector<std::uint8_t> uv_plane;
};

// One 48 kHz / 16-bit / 10 ms PCM frame.
struct PcmFrame {
  std::uint32_t sample_rate = kAudioSampleRateHz;
  std::uint16_t samples_per_channel = kAudioSamplesPerFrame;
  std::vector<std::uint8_t> data;
};

// Media session: decoded frames in, captured frames out.
class MediaSession {
 public:
  using VideoHandler = std::function<void(const Nv12Frame&)>;
  using AudioHandler = std::function<void(const PcmFrame&)>;

  virtual ~MediaSession() = default;
  virtual bool SendVideoFrame(const Nv12Frame& frame) = 0;
  virtual bool SendAudioFrame(const PcmFrame& frame) = 0;
  virtual void OnVideoFrame(VideoHandler handler) = 0;
  virtual void OnAudioFrame(AudioHandler handler) = 0;
  virtual bool RequestKeyframe() = 0;
  virtual Codec NegotiatedCodec() const = 0;
  virtual void Close(const std::string& reason) = 0;
};

// Data channel: reliable (file / clipboard / signaling) or unreliable (input).
class Stream {
 public:
  using MessageHandler = std::function<void(const std::vector<std::uint8_t>&)>;

  virtual ~Stream() = default;
  virtual bool Send(const std::vector<std::uint8_t>& payload) = 0;
  virtual void OnMessage(MessageHandler handler) = 0;
  virtual bool reliable() const = 0;
};

// Bridge: the only entry point into the RTC engine.
class Bridge {
 public:
  Bridge();
  ~Bridge();

  Bridge(const Bridge&) = delete;
  Bridge& operator=(const Bridge&) = delete;

  // Init must succeed before any other call.
  bool Init(const EngineConfig& config);

  // Establish the signaling-level association with a peer (instance agent).
  bool ConnectPeer(const std::string& peer_id);

  // Open the audio/video session with a connected peer. Returns nullptr on
  // failure; ownership stays inside the bridge.
  MediaSession* OpenMediaSession(const std::string& peer_id);

  // Open a data channel; reliable streams retransmit, unreliable ones do not.
  Stream* OpenStream(const std::string& peer_id, bool reliable);

  // Idempotent teardown.
  void Shutdown();

 private:
  struct Impl;
  Impl* impl_ = nullptr;
};

}  // namespace engine
}  // namespace clouddesk

#endif  // CLOUDDESK_ENGINE_BRIDGE_H_
