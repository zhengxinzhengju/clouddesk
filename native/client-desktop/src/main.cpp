// CloudDesk desktop control client - entry point skeleton.
//
// Scope of this batch: document the control flow the real client will follow
// once minirtc is packaged (legal gate G0). It speaks the same wire protocol as
// the Go `proto` package and drives input through the engine bridge:
//
//   1. parse a minimal command line (instance id, signaling url);
//   2. Init the engine with session-plane issued TURN credentials (NOTE: in the
//      real client the credentials arrive from the WSS registration reply,
//      never from the command line);
//   3. ConnectPeer, open the media session and the unreliable input stream;
//   4. run the frame/render loop (placeholder: the frame sink is wired to the
//      Slint UI in the UI batch).

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "engine_bridge.h"

namespace {

// Protocol header mirror (must match proto/msg.go: little-endian, 16 bytes).
struct MessageHeader {
  std::uint16_t version;
  std::uint16_t category;
  std::uint16_t type;
  std::uint16_t flags;
  std::uint32_t seq;
  std::uint32_t payload_len;
};

// Message categories (proto/msg.go).
constexpr std::uint16_t kCategoryInput = 0x0100;
constexpr std::uint16_t kCategorySession = 0x0500;

// Input sub-types (proto/input.go).
constexpr std::uint16_t kTypeMouseMove = 0x0003;

// Serialises one MouseMove message: header + i32 x + i32 y.
std::vector<std::uint8_t> EncodeMouseMove(std::int32_t x, std::int32_t y, std::uint32_t seq) {
  std::vector<std::uint8_t> buffer(16 + 8, 0);
  auto put_u16 = [&buffer](std::size_t offset, std::uint16_t value) {
    buffer[offset] = static_cast<std::uint8_t>(value & 0xFF);
    buffer[offset + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
  };
  auto put_u32 = [&buffer](std::size_t offset, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) {
      buffer[offset + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((value >> (8 * i)) & 0xFF);
    }
  };
  put_u16(0, 1);                    // protocol version
  put_u16(2, kCategoryInput);       // category
  put_u16(4, kTypeMouseMove);       // type
  put_u16(6, 0);                    // flags
  put_u32(8, seq);                  // sequence
  put_u32(12, 8);                   // payload length
  put_u32(16, static_cast<std::uint32_t>(x));
  put_u32(20, static_cast<std::uint32_t>(y));
  return buffer;
}

// Prints the wire bytes of one mouse move for manual inspection.
void PrintHex(const std::vector<std::uint8_t>& data) {
  for (std::uint8_t byte : data) {
    std::printf("%02x ", byte);
  }
  std::printf("\n");
}

}  // namespace

int main(int argc, char** argv) {
  std::string instance_id = (argc > 1) ? argv[1] : "inst-demo-001";
  std::string signaling_url = (argc > 2) ? argv[2] : "wss://127.0.0.1:8443/signal";

  clouddesk::engine::EngineConfig config;
  config.signaling_url = signaling_url;
  // TURN credentials are injected by the session-plane registration reply; the
  // skeleton leaves them empty on purpose (no hard-coded secret).
  config.video_codec = clouddesk::engine::Codec::kH265;

  clouddesk::engine::Bridge bridge;
  if (!bridge.Init(config)) {
    std::fprintf(stderr, "engine init failed\n");
    return 1;
  }
  if (!bridge.ConnectPeer(instance_id)) {
    std::fprintf(stderr, "connect peer %s failed\n", instance_id.c_str());
    return 1;
  }
  clouddesk::engine::MediaSession* media = bridge.OpenMediaSession(instance_id);
  clouddesk::engine::Stream* input = bridge.OpenStream(instance_id, /*reliable=*/false);
  if (media == nullptr || input == nullptr) {
    std::fprintf(stderr, "open session/stream failed\n");
    return 1;
  }

  // Decoded frames land here; the UI batch replaces the printf with a Slint
  // image upload.
  media->OnVideoFrame([](const clouddesk::engine::Nv12Frame& frame) {
    std::printf("frame %ux%u ts=%lld\n", frame.width, frame.height,
                static_cast<long long>(frame.timestamp_us));
  });

  std::uint32_t seq = 1;
  const auto payload = EncodeMouseMove(800, 450, seq);
  std::printf("mouse move wire bytes: ");
  PrintHex(payload);
  if (!input->Send(payload)) {
    std::fprintf(stderr, "send input failed\n");
    return 1;
  }
  std::printf("codec=%d frames_seen=%zu\n", static_cast<int>(media->NegotiatedCodec()), std::size_t{0});

  media->Close("client exit");
  bridge.Shutdown();
  return 0;
}
