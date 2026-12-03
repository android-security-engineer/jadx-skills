# 静态分析引擎（jadx-static-analysis）

本模块把「AI 能读反编译代码」升级为「AI 能做有证据的程序分析」。它是纯 Java 库，
不依赖 MCP / CLI / 任何大模型，可以单独使用。

## 一、模块边界

```
jadx-core  ──►  jadx-static-analysis  ──►  jadx-ai-cli (CLI / MCP / daemon / HTTP)
(反编译、SSA、CFG、         (图 / 数据流 / JNI / 混淆 /       (命令适配层，传输无关)
 基本块、classpath)          会话与证据)
```

- **不重复实现 JADX**：CFG、支配关系、循环、SSA、classpath 全部复用 `jadx-core`。
  本模块只做「查询与跨方法组合」，不重新解析字节码。
- **不执行目标 APK 的代码**：字符串解密只用白名单运算符做静态求值，绝不反射调用
  或运行 APK 里的方法。
- **可独立运行**：`jadx-static-analysis` 的测试直接加载真实 dex/apk，不经过 CLI。

## 二、核心决策

### 2.1 方法标识一律用完整签名

`com.example.Security.sign(java.lang.String,byte[]):java.lang.String`

只按方法名做 key 会让重载方法塌缩成同一个节点，任何基于它的调用图都是错的。
`MethodRef` 同时携带 jadx 的 `shortId`（`sign(Ljava.lang.String;[B)Ljava.lang.String;` 之类，
供 `--method-short-id` 使用）和 JVM 描述符（供 JNI 符号合成）。

### 2.2 每条结论带 `origin`

| origin | 含义 |
|---|---|
| `structural` | 直接读 jadx 模型（方法存在、字段在此写入、该偏移是 invoke） |
| `static_analysis` | 按明确规则推导（SSA def-use、已解析的调用目标、可达集） |
| `heuristic` | 模式推断，可能错（字符串解密形状、override 候选） |
| `unknown` | 无法判定（反射、未解析调用、无法解码的代码） |

结果同时带 `complete` / `truncatedBy`。**无法解析的关系写成 `unresolved`，不丢弃。**

### 2.3 IR 访问的两个真实陷阱（已在 `InstrAccess` 中解决）

1. jadx 在 codegen 后会**卸载**类，基本块/SSA/指令随之清空。因此分析入口使用
   `ProcessClass#forceProcess`（只跑分析 pass，不做 codegen），状态停在 `PROCESS_COMPLETE`。
2. `BlockSplitter` 把指令**搬进基本块**后，扁平指令数组只剩少量残片。取 IR 必须
   优先从基本块读取；且在 shrink/inline 之后，大部分小方法体**内联进了 `RETURN` 的参数里**，
   因此需要 `allInstructions()` 下钻包裹指令，否则一条 10 步的方法只看到 1 条指令。

这两点是实测出来的（大 APK 上表现为「什么都扫不到」和「节点预算瞬间耗尽」），
不是理论推测。

## 三、能力

### 3.1 程序图（`jadx.staticanalysis.graph`）

| 能力 | 说明 |
|---|---|
| 方法级调用图 | 从 IR 的 `BaseInvokeNode`/`ConstructorInsn` 读取，不看反编译文本 |
| 调用目标解析 | 静态/直接/构造 = 单一确定目标；虚调用/接口 = 声明目标 + `getClsp().getImplementations()` 得到的 override 候选，逐个标 `inferred` |
| 未解析调用 | 目标不在应用内 → `UNRESOLVED` 边，携带 `[unresolved]` 标记的符号 id |
| caller 查询 | 优先用 jadx 已算好的 `MethodNode.getUseIn()`（O(1)）；仅在无 usage 信息时才全量扫描，并受预算约束 |
| 可达集 | 有界 BFS，带深度限制 |
| CFG | 复用 jadx 基本块：后继/前驱、分支条件（含内联在 RETURN 里的 `IF`）、支配点、循环（含 `LoopInfo` 嵌套与出口）、异常边 |

### 3.2 数据流（`jadx.staticanalysis.flow`）

- **def-use**：SSA `getAssignInsn()` / `getUseList()`；Phi 展开为带前驱块标记的入边；
  字段/数组访问标为 `conservative`（非 `direct`）。
- **跨方法**：参数↔实参双向映射、return→caller、字段写→读、递归有界。
  遇到无方法体（native/abstract）、未解析目标、反射时，产出一个 `STOPPED` 步骤并记录原因。
- **预算**：深度、节点数、路径数、墙钟时间；超出即截断并写明 `maxDepth(..)` 等。

### 3.3 JNI（`jadx.staticanalysis.jni`）

- 按 JNI 规范做名称编码（`.`/`/`→`_`，`_`→`_1`，`;`→`_2`，`[`→`_3`，其它→`_0xxxx`）。
- 每个 native 方法生成短名与长名候选，与APK 内 `.so` 的 `.dynsym` 导出（`ElfSymbols`）逐一比对。
  - 命中 → `binding.confirmed=true` + 库名 + SHA-256。
  - 未命中但存在 `JNI_OnLoad` → `dynamicRegistrationLikely`（**启发式**，明确标注）。
- 参数来源（调用点实参的 SSA 位置）、调用链、返回值消费点。
- `NativeAnalysisTarget`（schemaVersion `1.0`）可 JSON 导出，供 unidbg 等外部工具使用；
  **不猜测任何 native 地址或未经验证的映射。**

### 3.4 混淆（`jadx.staticanalysis.obf`）

- 短名比例、反射站点、动态加载、wrapper/proxy、opaque predicate、JNI 委托、字符串解密候选。
- **字符串解密**只在整条表达式可证明为常量时给出 `recoveredValue`（`StaticStringEvaluator`，
  白名单：字面量、`CONST_STR`、加减乘除/位运算、少量纯 JDK String 方法）。
  无法证明时返回 `constant:false` + `reason`，**绝不把静态推断当成真实解密结果**。
- 反射：常量类名/方法名可恢复 → `constant-target`；不可 → `unresolved`。
- 重命名只产出**建议**（原签名、建议名、理由、证据、置信度、影响面、`applied:false`），
  实际应用走高德 `rename` 命令（jadx alias 机制，可回滚）。

### 3.5 会话与证据（`jadx.staticanalysis.session`）

- `AnalysisSessionStore`：单 JSON 文件（非数据库），原子写入，schema 版本化，可恢复。
- `Evidence` 位置以「类 + 完整方法签名 + 字节码偏移」为主，**行号只作辅助并标记
  `decompiledLineIsStable:false`**。
- `Hypothesis` 五态（PROPOSED / INVESTIGATING / SUPPORTED / REFUTED / INCONCLUSIVE）。
  `evaluate()` 由证据推导状态：无证据不能 `SUPPORTED`，正反证据并存 → `INCONCLUSIVE`。

## 四、传输层统一

`jadx-ai analyze --op <op>` 是唯一入口，经 `CommandDispatch.run("analyze", ...)` 分发，
因此 CLI、MCP（`jadx_analyze`）、daemon、HTTP 共享同一实现。

op 列表：`call-graph`, `call-paths`, `reachable`, `cfg`, `def-use`, `dataflow`,
`native-list`, `native-analyze`, `obfuscation`, `reflection`, `renames`,
`session-create`, `session-load`, `session-evidence`, `session-hypothesis`,
`session-evaluate`, `session-export`。

## 五、已知局限

1. **虚调用**只能给候选，不能给唯一目标；`inferred` 边可能不是运行时目标。
2. **反射**若类名/方法名不是可静态恢复的常量，调用图必然有洞——引擎会标 `unresolved`。
3. **跨方法数据流**不建模对象别名/堆；字段流是保守近似（同方法内写→读可见，跨方法标未知）。
4. **JNI 动态注册**（`RegisterNatives`）无法仅从 Java 侧还原具体映射，只报「很可能」。
5. **字符串解密**只支持可证明常量的表达式；需执行才能确定的，明确报告而不猜测。
6. 文本形态的 jadx 反编译可能失真；本模块优先读 IR，但 `obfuscation` 的短名统计仍是启发式。

## 六、验证方式

```bash
./gradlew :jadx-static-analysis:test        # 56 个引擎测试，全部基于真实 dex/apk
./gradlew :jadx-ai-cli:test                 # 含 MCP 协议、绑定策略、分发适配
./gradlew :jadx-ai-cli:jacocoApiCoverageCheck
```

测试夹具用 javac → d8 生成真实 dex/apk（源码在
`jadx-static-analysis/src/test/fixture-src`），含：重载、抽象类+接口分派、分支合并、
循环、字段/数组访问、三层调用链、递归；JNI 夹具带真实导出 `Java_com_example_jni_Signer_sign__...`
的 `.so`；混淆夹具带常量拼接解密方法与两种反射形态。
