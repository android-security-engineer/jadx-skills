# 静态分析引擎 —— 性能与局限实测记录

测量环境：Linux，JDK 21（Corretto），16 线程，默认堆。样本为真实 APK。

## 一、载入基线

| 操作 | 样本 | 规模 | 墙钟 | 峰值 RSS |
|---|---|---|---|---|
| `info` | jiaoguo_base.apk (91 MB) | 9,155 类 / 88,443 方法 / 55,568 字段 | 20.8 s | 4.4 GB |

载入是主要成本，且全部在内存中进行（与 JADX 一致）。

## 二、全项目扫描

| 操作 | 规模 | 墙钟 | 覆盖 | 完整性 |
|---|---|---|---|---|
| `--op obfuscation` | 18,391 类（含内部类） | < 60 s（预算 60 s） | 全量 | `complete:true` |

### 修复前 / 修复后的真实缺陷

1. **caller 查询与入度统计** 最初按「遍历每个方法的所有被调边再计数」实现，
   在 9k 类 APK 上单独就要数分钟。改为使用 jadx 载入期已构建的
   `MethodNode.getUseIn()`（O(1)），并保留受预算约束的全量扫描作为后备。
2. **`Budget(0,0,0,0)` 被 clamp 成每项 1**，默认预算实际只能处理 1 个节点，
   全项目扫描看似「什么都没找到」。改为「0 或负值 = 使用默认值」。
3. **`maxNodes=5000`** 让全量扫描只覆盖 714/18391 类（`truncatedBy: maxNodes`）。
   默认提高到 200,000，墙钟时间成为主约束。
4. **stdout 混入日志**：jadx-ai-cli 缺少 logback 配置，默认 root 日志打到 stdout，
   直接污染 CLI 的 JSON 输出与 MCP 协议流。新增 `logback.xml`，所有日志走 stderr，
   root 级别 `WARN`。

## 三、单点查询（有界）

| 操作 | 样本 | 墙钟 |
|---|---|---|
| `--op call-graph`（91 MB APK，带 caller 查询） | 9,155 类 | < 30 s（含 20 s 载入，`complete:true`） |
| `--op call-graph`（小 dex，无 daemon） | 5 类 | ≈ 0.95 s（含载入） |
| `--op call-graph`（小 dex，daemon 热） | 5 类 | ≈ 0.40 s |

daemon 复用已载入工程，热查询约快 **2.4×**（0.40 s vs 0.95 s），且随 APK 增大差距扩大。

## 四、并发

8 个独立 `jadx-ai` 进程同时对同一 APK 做 `native-analyze`：全部返回一致结果
（`confirmed-by-export`），总墙钟 2.26 s。每个进程独立加载，无共享状态冲突。

## 五、内存

- 91 MB APK 全量载入峰值 RSS ≈ 4.2–4.4 GB（含类集合、CFG、SSA、usage 索引）。
- 分析引擎本身按需构图、结果缓存，未在载入之外引入显著的常驻结构。
- native 库字节读取上限 96 MB（`NativeLibraryIndex.DEFAULT_BYTE_CAP`），
  超出标记 `truncated`，避免超大 `.so` 撑爆内存。

## 六、长时间运行 / MCP 稳定性

- 13 个 MCP 协议测试覆盖：通知不回响应、id 类型往返、版本协商、错误码、
  `tools/call` 的 `isError` 内容通道、stdout 纯净、30 次连续请求保持同步。
- `tools/call` 失败以 `result.isError:true` 返回，不伪装成传输层错误。

## 七、局限（必须如实报告的部分）

1. 虚调用/接口分派只给候选（`inferred`），不保证运行时目标。
2. 非常量反射目标无法解析，调用图必然有洞 → 标 `unresolved`。
3. 跨方法数据流不建模堆与对象别名；字段流为保守近似。
4. `RegisterNatives` 动态注册的 Java↔native 映射无法仅从 Java 侧证明，只报「很可能」。
5. 字符串解密仅支持可证明为常量的表达式；需执行才能确认的，明确报告而不猜测。
6. 全项目扫描受墙钟预算约束；超出时 `complete:false` 且给出 `truncatedBy`。
