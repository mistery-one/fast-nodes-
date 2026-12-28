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

需要在仓库 Secrets 里配置 `GH_PAT`，用于 GitHub API 搜索和规避匿名限流。Pull Request 会由 `test-build-script` 工作流自动运行单元测试。

## 本地运行

```bash
python -m pip install -r requirements.txt
python -m unittest -v test_build.py
python build.py
```

本地运行需要 Python 3.15+。`build.py` 会自动下载 Mihomo 内核到当前目录。
