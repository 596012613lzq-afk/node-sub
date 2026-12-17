# node-sub

定时拉取远程订阅源，合并本地固化节点，去重并过滤无效地址后生成标准 base64 订阅文件，供 Hiddify / v2ray 等客户端导入自动更新。

## 订阅地址

- base64 订阅（客户端填这个）：
  `https://raw.githubusercontent.com/596012613lzq-afk/node-sub/main/dist/sub.txt`
- 明文节点列表：
  `https://raw.githubusercontent.com/596012613lzq-afk/node-sub/main/dist/nodes.txt`

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `sources.txt` | 远程订阅源 URL，每行一条 |
| `nodes.txt` | 本地固化的单节点串，作为兜底 |
| `scripts/build.mjs` | 构建脚本：拉源 → 解析 base64 / clash → 合并去重 → 过滤无效地址 → 输出 dist |
| `dist/nodes.txt` | 去重后的明文节点 |
| `dist/sub.txt` | 整体 base64 编码的标准订阅 |

## 运行方式

- **定时**：GitHub Actions 每 6 小时自动跑一次，有变更才提交。
- **手动**：仓库页面 `Actions` → `Update Sub` → `Run workflow`。
- **本地**：`node scripts/build.mjs`（Node 18+，无第三方依赖）。

## 注意事项

- 仓库公开，节点凭证会一并公开，仅限自用测试。
- 免费公开节点存活率低，脚本不做全量连通性测试，由客户端延迟测速选优。
- 国内网络直连 `raw.githubusercontent.com` 可能不通；若订阅拉取失败，需先有可用代理或改用镜像地址。

---

最近手动触发重建：2026-12-17