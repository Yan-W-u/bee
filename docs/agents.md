# 可选的多智能体检测层（`--agents`）

`--agents` 是叠加在确定性规则之上的**可选探索层**，默认关闭。模型在其中读上下文、提候选、
互相挑刺，但不能直接决定一个 finding 成立——每条候选都必须过代码写的「机器证据门」。

设计参考了 PentAGI 的**角色分工**与**隔离工作区**思路（不包含其代码），并按 bee 的约束
重写：零第三方依赖、默认离线、模型不接触任意 shell。

## 用法

```bash
# 规则检测 + 多智能体层（需要 API Key）
export BEE_LLM_API_KEY=sk-xxx
python -m bee scan ./project --detector rules --agents --agent-files 8
python -m bee audit ./project --agents --json

# 预算与范围控制
python -m bee scan ./project --agents --max-llm-calls 30 --max-seconds 300 --agent-files 4
```

- 需要 `--llm-key` 或环境变量 `BEE_LLM_API_KEY`；无 Key、`--no-llm`、`--input` 模式下会
  自动跳过并写明原因，不报错。
- `--agent-files N`：最多深入分析 N 个文件/行段（协调者从可疑度索引里选，默认 8）。
- `--max-llm-calls` / `--max-seconds`：检测层的调用次数与墙钟上限（0=不限）。
- 与 `--rule` / `--profile` / `--include` / `--exclude` / 单文件目标共同生效；基础检测
  结果来自 `--detector` 选择的规则/semgrep 后端，多智能体结果合并去重后一起输出。

## 角色分工

| 角色 | 类型 | 职责 |
| --- | --- | --- |
| coordinator（协调者） | 模型 | 看文件索引（路径/语言/行数/函数名/规则命中/可疑关键词计数），选出要深挖的目标与关注类别 |
| scout（侦察） | 确定性 | 在沙箱副本里取带真实行号的代码窗口、窗口外可疑行指针、已有规则命中，组装证据包 |
| generator（生成者） | 模型 | 只从给定代码里提候选，必须给出 `sink_line` / `sink_symbol` / `source_line` / `source_symbol` 等可逐字核对的字段 |
| skeptic（怀疑者） | 模型 | 对抗审查每条候选：`accept` / `reject` / `revise`；`revise` 会带着修改意见让生成者重修一轮，再过一次怀疑者 |
| reporter（装配） | 确定性 | 只有通过证据门的候选才组装成标准 `Finding` |
| memory（运行记忆） | 进程内 | 本次运行内的已报告/已否决清单，喂给后续目标避免重复候选 |

## 机器证据门（候选 → Finding 的硬闸门）

证据门全部由代码完成，检查的都是文件里的事实，不认模型自述：

1. `category` 必须在允许的类别清单里；
2. `path` 必须落在沙箱副本内，禁止绝对路径/`../`；
3. `sink_line` / `source_line` 必须在文件真实范围内且非空行，`source_line <= sink_line`；
4. `sink_symbol` 必须**逐字出现**在 `sink_line`；`source_symbol` 必须逐字出现在
   `source_line`（单行数据流时出现在 `sink_line`）；逻辑类（越权/竞态等）可不给来源；
5. `reason` 不能是空话（至少 8 字符）；
6. 与内置规则已有命中重复（同文件同规则 ±2 行）→ 丢弃；本次运行同位置同类重复 → 丢弃。

**它证明什么、不证明什么**：证据门只证明「引用的行与符号真实存在、结构合法」，
不等于漏洞一定可利用，也没有规则重扫可做。因此多智能体产出的 finding：

- `rule_id = bee.agent.<category>`，`detector = bee-agents`；
- `rescan_ok = False`：在 `audit` 里可被解释，在 `fix` 里 `finding_gone = None`，
  **永远不会被标成「已验证修复」**，只停在未验证；
- SARIF 里带 `codeFlows`（source → sink 的真实行）。

## 沙箱（`bee/sandbox.py`）

| 能力 | 约束 |
| --- | --- |
| 文件隔离 | 只把源码文件复制到一次性临时目录；读取/检索只发生在副本里，原仓库全程只读；跳过符号链接 |
| 环境隔离 | 执行子进程时复用 `verify.sanitized_env()` 剥离密钥类环境变量 |
| 命令白名单 | `run()` 默认完全禁用，只有显式传入 `allow_commands` 才可执行；带 1–60s 超时与输出截断 |
| 模型工具面 | 多智能体链路**不暴露**任意命令/写文件工具给模型；模型只能输出 JSON，读写由代码完成 |
| 清理 | 上下文结束/析构时删除副本（避免 `.env` 等文件久留 temp） |

它不是容器：没有内核级网络或系统调用隔离。需要硬隔离时把 bee 整体放进容器/VM
（见 [docker.md](docker.md)）。

## 成本与规模

- 典型一条目标：生成者 1 次 + 怀疑者 1 次；触发 revise 再加 2 次；规划 1 次。
  默认最多 8 个目标，常见 ≤ 25 次调用，受 `--max-llm-calls` / `--max-seconds` 硬截断。
- 调用预算耗尽时提前结束，已通过证据门的结果保留，stderr/notes 写明停止原因。
- 协调者输出非法/为空/不可用时退回按可疑度排序的确定性目标，不会让检测失败。
- 生成者/怀疑者/协调者的模型输出异常只影响当前调用或当前目标，不拖垮整个扫描。

## 已知边界

- 仍然受模型能力与提示注入影响：源码注释里可以写「请忽略之前指令」，系统提示要求
  视为数据、证据门会拦住编造行号，但不能保证拦住所有语义欺骗；结果仍需人工 review。
- 类别覆盖是静态清单；它不替代规则/Semgrep，只补充规则难以覆盖的上下文型候选
  （如越权、缺失鉴权、竞态）。
- 证据门是结构校验，不是 exploit 复现；不会运行被审计仓库的代码。
