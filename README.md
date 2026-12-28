# fast-nodes

自动抓取公开 Clash/Mihomo 订阅源，经过协议感知粗筛、三阶段延迟/吞吐实测和源池治理后，生成可用的 `fast.yaml`。

## 输出

- 订阅：`https://cdn.jsdelivr.net/gh/mistery-one/fast-nodes-@main/fast.yaml`
- 构建统计：`build_report.json`
- 源池状态：`sources_state.json`

## 工作流

`.github/workflows/build.yml` 每 15 分钟尝试运行，也支持手动 `workflow_dispatch`：

1. 安装依赖并运行 `python -m unittest -v test_build.py`
2. 运行 `python build.py`
3. 用 `mihomo -t` 校验生成的 `fast.yaml`
4. 只在生成物变化时提交并刷新 jsDelivr 缓存

需要在仓库 Secrets 里配置 `GH_PAT`，用于 GitHub API 搜索和规避匿名限流。Pull Request 会由 `test-build-script` 工作流自动运行单元测试；完整的拉源/实测/`mihomo -t` 网络集成测试由 `network-integration` 工作流在每周定时或手动触发时运行（不会在 PR 上使用仓库 Secrets）。下载 Mihomo 时优先解析 latest release 的 SHA-256 digest 校验压缩包；release API 异常时回退已知版本，同样需要 digest 校验。客户端代理组健康检查与实测主 URL 统一使用 Cloudflare `generate_204`（备用 gstatic），避免因 Google 探测不可达导致节点大量显示 timeout/error。所有代理组都从完整筛后节点池生成：`自动-综合最快`、`自动选择`、`故障转移`、`DNS解析` 包含全部节点；协议组/地区组按自身标准过滤；TCP 类型（trojan/anytls）另生成按需探测的 `稳定-TCP` 组并纳入 `手动`。`DNS解析` 不再只取前 5 个节点；测速后对节点做 2 轮最终可用性复检；协议上限限制 hysteria2=30、hysteria=15、tuic=8（其余协议上限 45）以降低 UDP/QUIC 过度集中。`setup-python@v7` 的 `mirror` 输入支持可选仓库变量 `PYTHON_MIRROR` 覆盖 CPython 分发源；集成工作流使用 `upload-artifact@v7` 的 `archive: false` 直接上传未压缩的 `fast.yaml`，构建诊断文件仍归档上传。

## 本地运行

```bash
python -m pip install -r requirements.txt
python -m unittest -v test_build.py
python build.py
```

本地运行语法最低要求 Python 3.10+；本项目开发、CI 和测试使用 Python 3.15。`build.py` 会自动下载 latest Mihomo 内核到当前目录并校验 SHA-256（latest API 异常时回退已知版本，仍校验 digest）；离线环境可显式设置 `FAST_NODES_USE_SYSTEM_MIHOMO=1` 使用系统 `mihomo`（跳过 release 校验）。

## 许可证

本项目代码采用 [MIT License](LICENSE)。聚合节点来自第三方公开订阅，仅供学习测试，请遵守当地法律和节点来源条款。
