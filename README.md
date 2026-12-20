# authz-scan

BOLA / BFLA 越权检测工具（授权测试用）。通过多身份差分重放 REST API 请求，发现对象级越权（BOLA/IDOR）和功能级越权（BFLA）。

仅用于本地靶场或你拥有书面授权的目标。

## 主要能力

- **OpenAPI 3.x / Swagger 2.0 解析**：自动提取带路径参数的接口、路径参数名与示例值。
- **路径模板解析**：支持数字 ID、UUID、用户名、slug 等非数字资源标识；`{param}` 未解析到真实值时不会发出无效请求。
- **资源值采集**：两路来源——① 对集合接口（如 `GET /api/v1/books`）按 owner 身份请求并提取返回 JSON 中的 ID；② 从 HAR / Burp XML / 原始 HTTP 请求导入。
- **多身份差分**：owner、其他普通用户、匿名、管理员四类视角重放同一路径，比较状态码与响应结构。
- **动态噪声过滤**：忽略 timestamp、request_id、trace_id 等字段后做归一化相似度；置信度分 high/medium。
- **安全默认值**：默认只重放 GET/HEAD/OPTIONS，非幂等请求需要显式 `--allow-unsafe`，避免误删数据。
- **报告**：JSON + 单文件 HTML，包含每条发现的路径模板、具体路径、测试身份、置信度、证据片段。

## 快速开始

```bash
pip install -r requirements.txt

# 1) 启动本地靶场（vuln 模式）
set LAB_MODE=vuln && python lab/app.py

# 2) 另开终端扫描
python -m authzscan \
  --target http://127.0.0.1:8000 \
  --spec lab/lab.openapi.json \
  --accounts-file benchmark/accounts.json \
  --insecure --out report.html
```

`accounts.json` 示例：

```json
[
  {"name": "alice", "role": "user", "headers": {"X-Token": "alice-token"}},
  {"name": "bob",   "role": "user", "headers": {"X-Token": "bob-token"}},
  {"name": "admin", "role": "admin", "headers": {"X-Token": "admin-token"}}
]
```

## 本地基准测试

`lab/` 是一个可切换 `vuln` / `secure` 模式的 Flask API：

| 接口 | vuln 模式 | secure 模式 |
| --- | --- | --- |
| `GET /api/v1/books/{book_id}` | 任意登录用户可读他人书籍（BOLA） | 非 owner 返回 403 |
| `GET /api/v1/reports/{report_id}` | 任意登录用户可读他人报告（BOLA） | 非 owner 返回 403 |
| `GET /api/v1/admin/stats` | 任意登录用户可读（BFLA） | 非 admin 返回 403 |
| `GET /api/v1/admin/audit` | 非 admin 返回 403（对照组） | 非 admin 返回 403 |
| `GET /api/v1/public/books` | 公开接口（`x-public: true`） | 公开接口 |

运行：

```bash
python benchmark/run_benchmark.py
```

当前结果（见 `benchmark/results.json`）：

| 指标 | 数值 |
| --- | --- |
| vuln 模式已知 BOLA 资源 | 3 |
| 检出 BOLA 资源 | 3 |
| vuln 模式已知 BFLA 端点 | 1 |
| 检出 BFLA 端点 | 1 |
| vuln 模式 findings | 5（BOLA 3 + BFLA 2） |
| secure 模式误报 | 0 |
| 每种模式发送请求 | 17 |

> 注意：这是自建小靶场的基准，不是对真实生产系统的评测。

### 外部靶场：VAmPI（Docker）

用 Docker 启动上游 VAmPI（`vulnerable=1` 与 `vulnerable=0` 各一个容器），同一套扫描器直接对比：

```bash
# 容器
docker run -d --name vampi-vuln   -e vulnerable=1 -p 127.0.0.1:5031:5000 erev0s/vampi:latest
docker run -d --name vampi-secure -e vulnerable=0 -p 127.0.0.1:5032:5000 erev0s/vampi:latest
curl http://127.0.0.1:5031/createdb && curl http://127.0.0.1:5032/createdb

# 扫描与统计（需要本机 Python + requests）
python benchmark/run_vampi_docker.py --vuln-url http://127.0.0.1:5031 --secure-url http://127.0.0.1:5032
```

实测结果（`benchmark/results-vampi-docker.json`）：

| 指标 | 数值 |
| --- | --- |
| VAmPI `vulnerable=1` 已知可越权读取的书 | 3（name1 / name2 / admin 各 1 本） |
| 检出 | 3 |
| 漏报 | 0 |
| 误报（额外发现） | 0 |
| `vulnerable=0` 模式 findings | 0 |
| 每种模式发送请求 | 11 |

vuln 模式共 4 条 finding（3 个书名 × 两个攻击身份 name1/name2 中的可越权组合，其中 admin 的书被两个普通用户读到，各记 1 条）。

注意：VAmPI 的 `/createdb` 偶发因随机书名冲突返回 500，重试即可；它自身对 BOLA 的判定是“任意登录用户可读任意书”，因此宿主机端的 ground truth 就是 3 本书。

## 目录结构

```
authzscan/
  cli.py          命令行入口
  engine.py       BOLA/BFLA 差分引擎
  spec.py         OpenAPI/Swagger 解析
  traffic.py      HAR / Burp XML / raw HTTP 导入
  resources.py    资源值采集
  responses.py    动态噪声过滤 + 相似度
  report.py       JSON / HTML 报告
  client.py       限速 HTTP 客户端
lab/              可切换漏洞模式的本地靶场
benchmark/        基准脚本与结果
tests/            自包含测试（无需 pytest）
```

## 测试

```bash
python tests/test_core.py
```

## 后续可扩展

- 接入 VAmPI / crAPI 做外部靶场评测；
- 支持 OpenAPI example / enum 的自动实例化；
- 使用 GraphQL introspection 或 Postman collection 作为输入；
- BFLA 检测加入角色矩阵（低权限角色 A/B 对比）。
