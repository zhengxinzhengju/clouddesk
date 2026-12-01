# CloudDesk 桌面控制端（C++17 骨架）

> **重要：本机无 C++ 工具链，本目录未做编译验证。** 代码仅作为接口契约与实现骨架归档，供后续具备
> Windows / macOS / Linux C++ 工具链的机器（或 CI）落地时直接接管。

## 目录

```
native/client-desktop/
├── CMakeLists.txt          # 构建契约（minirtc 通过 MINIRTC_ROOT 注入）
├── README.md
└── src/
    ├── main.cpp            # 入口骨架：参数解析 → 引擎初始化 → 打开会话/输入流 → 发一条 MouseMove
    ├── engine_bridge.h     # 防腐层头文件（与 Go engine 包一一对应）
    └── engine_bridge.cpp   # 桥接桩实现（回环 stub，接口与真实 minirtc 绑定一致）
```

## 构建前置（真实构建时）

1. C++17 编译器（MSVC 2019+ / Clang 12+ / GCC 11+）与 CMake ≥ 3.20；
2. minirtc SDK（版本基线以架构文档 RK-08 锁定值为准），通过
   `-DMINIRTC_ROOT=<sdk 路径>` 注入；**不在仓库内硬编码路径或密钥**；
3. LGPL 链接形态（动态 / 静态+重链接材料）以法务 G0 书面结论为准，写入 CI 校验；
4. UI 框架（Slint 评估结论见 PRD 9.2）在 UI 批次接入。

```bash
cmake -S native/client-desktop -B build/client -DMINIRTC_ROOT=/path/to/minirtc
cmake --build build/client
```

## 接口契约（对齐 Go 实现，只经防腐层）

| C++ | Go（本项目） | 说明 |
|---|---|---|
| `engine::Bridge::Init` | `engine.Engine.Init` | 配置含信令地址、TURN 临时凭据、编解码偏好 |
| `engine::Bridge::ConnectPeer` | `ConnectPeer` | 建立与实例的关联 |
| `engine::Bridge::OpenMediaSession` | `OpenMediaSession` | NV12 视频 + 48kHz/10ms PCM 音频 |
| `engine::Bridge::OpenStream(peer, true)` | `OpenReliableStream` | 文件/剪贴板/信令类消息 |
| `engine::Bridge::OpenStream(peer, false)` | `OpenUnreliableStream` | 键鼠等低延迟事件 |
| `MediaSession::SendVideoFrame` | `SendVideoFrame` | 帧缓冲借用语义：返回前完成拷贝 |
| `Stream::OnMessage` | `ReliableStream.OnMessage` | 接收回调 |

消息字节布局与 `proto/msg.go` 一致：16 字节小端头（version/category/type/flags/seq/payloadLen）
+ 消息体；`main.cpp` 中的 `EncodeMouseMove` 是键鼠消息的参考实现。

## 已知差异 / 后续接线

- TURN 凭据：真实客户端从 WSS `turn_credentials` 消息获取，命令行为空占位；
- 视频渲染：当前仅打印帧元信息，UI 批次接 Slint；
- 输入注入以外的协议（剪贴板/文件/截图）在 C++ 侧尚未实现，Go 侧已完整（`proto` + `transfer`）；
- 本骨架的 `engine_bridge.cpp` 使用回环 stub，替换为 minirtc 绑定时只改该文件，
  `main.cpp` 与业务代码不需要改动（防腐层原则）。
