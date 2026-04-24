# 贡献指南（CONTRIBUTING）

感谢你对 CHANGMEN（Windows EDR）项目的兴趣。

## 贡献前须知

- 本仓库包含内核驱动/筛选器代码。请在虚拟机与测试签名环境中验证，避免影响生产机器。
- 不要提交任何敏感信息：密钥、证书、私有 URL、客户环境数据、内网 IP/域名、样本等。
- 我们更倾向于“小而可审”的改动：一次 PR 解决一个问题。

## 开发环境

- Visual Studio 2022（C++ 桌面开发工作负载）
- Windows Driver Kit (WDK)
- 可选：vcpkg 清单模式（见根目录 `vcpkg.json`）

## 提交 PR 前检查

- 能在 x64（Debug/Release）完成编译（至少包含你改动到的工程）。
- 运行 `ChangmenAgent` 的 `--local-only` 路径不崩溃，且能生成 `changmen_findings.jsonl`（在驱动未加载时“打开设备失败并退出”属于预期）。
- 若改动涉及协议/事件字段，请同步更新文档（根目录 `README.md`，以及相关子模块 `README.md`）。

## 代码风格

- C/C++：保持现有风格即可；尽量避免引入新的宏技巧与模板元编程。
- 安全相关：默认选择“安全失败（fail-closed）”或明确记录“安全降级（fail-open）”理由。

## 许可

提交贡献即表示你同意在本仓库的许可证（见 `LICENSE`）下授权你的贡献内容。
