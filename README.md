# ipvs-connection-sync-validator

面向 IPVS / LVS 连接同步场景的**确定性离线校验器与参考状态机**。它复现两个 director
共用同一 virtual service 时的控制面分区、旧同步批次回放、五元组复用、迟到 FIN/RST、
后端健康抖动和 NAT 端口回收，并验证“代次身份 fencing + 事务式同步 + 排空栅栏 +
有界内存”是否能阻止错误状态覆盖新流。

本仓库不操作真实内核 IPVS、不发送真实报文、不依赖第三方库；所有时间均为输入事件携带的
逻辑毫秒。它适合作为：

- 事故序列的可执行回归测试；
- 连接模板 / 同步批次 / NAT 映射状态机的参考实现；
- SLO 阈值判定与验收报告生成器；
- 真实 IPVS 同步协议改造前的语义验证工具。

## 对应故障与硬性不变量

| 题目中的故障 | 本仓库的防护 | 关键拒绝码 |
| --- | --- | --- |
| 旧 director 恢复后继续同步历史模板 | 每个 VS 维护单调 `term` 与唯一 leader；旧 term 批次在提交前整体拒绝，旧 director 标记 `FENCED` | `STALE_DIRECTOR_TERM`、`DIRECTOR_GENERATION_FENCED` |
| 相同五元组被新流复用 | 五元组只是查找键；每次复用分配递增 `incarnation` 和独立 `flow_id`，旧记录保留墓碑与最终序列号 | `STALE_FLOW_INCARNATION`、`RESURRECTED_CLOSED_FLOW` |
| 旧模板把已关闭连接送往另一后端 | 模板带版本 CAS、flow incarnation、后端 generation；当前流固定后端，批次不得同代次改绑 | `FLOW_INCARNATION_MISMATCH`、`BACKEND_IDENTITY_MISMATCH`、`TEMPLATE_BACKEND_REBIND`、`TEMPLATE_VERSION_ROLLBACK` |
| 迟到 FIN/RST 清除新流状态 | TCP 序列号窗口与旧墓碑共同判定；旧序列号控制报文只忽略，不修改当前流 | `STALE_CONTROL_SEQUENCE`、`FLOW_IDENTITY_MISMATCH` |
| 健康检查短时翻转导致两个 director 转发不一致 | 后端 `drain_epoch` 是集群级单调栅栏；开始摘除后，新流选择一律拒绝；健康恢复不能清除 drain | `BACKEND_DRAINING`、`STALE_DRAIN_EPOCH` |
| NAT 端口回收后旧批次映射到不同租户 | 每个端口每次分配递增 `allocation_epoch`，映射绑定 tenant/flow；旧 epoch 不得覆盖新映射 | `STALE_NAT_ALLOCATION_EPOCH`、`NAT_PORT_TENANT_REUSE_CONFLICT` |
| 同步批次 ID / 序号复用 | `batch_id` 不可变且内容校验和绑定；相同批次幂等，同 ID 不同内容冲突，序号单调 | `BATCH_ID_REUSE_CONFLICT`、`STALE_BATCH_SEQUENCE`、`BATCH_CHECKSUM_MISMATCH` |
| 切换或同步失败留下两个活跃 director | 选举原子替换 leader；`check_invariants()` 审计每个 VS 的 ACTIVE director 数量；批次预校验失败不产生部分提交 | `MULTIPLE_ACTIVE_DIRECTORS`、`LEADER_NOT_ACTIVE` |
| 一个 VS 事故影响其他 VS | `FlowKey`、director、backend、NAT 与审计均按 `vs_id` 隔离；canonical 场景持续验证 VS-B 转发 | `UNKNOWN_VIRTUAL_SERVICE` |
| 状态内存无上限 | 五类状态均使用 `BoundedMap`，支持条目上限和近似字节上限；超限默认 fail-closed | `CapacityExceeded`、`TEMPLATE_MEMORY_LIMIT`、`NAT_MEMORY_LIMIT` |

## 核心身份模型

### 1. 流身份不等于五元组

```text
FlowKey      = (vs_id, FiveTuple(protocol, src_ip, src_port, dst_ip, dst_port))
FlowIdentity = (flow_id, FlowKey, incarnation)
```

同一 `FlowKey` 上的旧流关闭后进入 `FlowTombstone`，记录 `client_isn`、最终序列号、
后端和 NAT epoch。新 SYN / 新流获得更大的 `incarnation`。因此：

- 五元组、客户端端口或 NAT 端口重复，都不会让旧流成为新流；
- 旧 FIN/RST 的序列号落在旧连接窗口时，不会关闭新 incarnation；
- 显式引用旧 `flow_id` 的转发会在身份 CAS 处被拒绝。

### 2. Director 代次与唯一有效 leader

每个 virtual service 独立维护：

- `term`：每次选举单调递增；
- `fence_token`：代次栅栏；
- `leader_id`：唯一当前 leader；
- `DirectorRecord.state`：`REGISTERED / ACTIVE / STANDBY / CANDIDATE / PARTITIONED / RECOVERING / FENCED`。

分区事件先把旧 director 置为 `PARTITIONED`；新 leader 选举成功后，旧记录立即变为
`FENCED`。旧 director 重连时如果 `term < current_term` 或不再是 leader，只能以
只读/隔离身份观察新代次，不能提交模板、修复连接或复活状态。

Canonical 事故中逻辑时间线为：分区 `t=400ms`，开始切换 `t=500ms`，新 director 当选
`t=560ms`，分区到生效为 **160ms**，满足 `< 2000ms`。

### 3. 事务式同步批次

`SyncBatch` 包含：

- 全局唯一 `batch_id`；
- `vs_id + source_director + term + sequence`；
- CRC32 canonical JSON checksum；
- `TemplateEntry`、`NatMapping`、`BackendHealthEntry` 列表。

提交顺序为：

1. 校验逻辑时间与 checksum；
2. 处理重复 `batch_id` / 幂等重放；
3. 检查序号高水位；
4. 校验 source director 是否为当前 term 的唯一 leader；
5. 对所有模板、NAT、后端更新做预校验和容量预检；
6. 全部通过后才提交 NAT、后端和模板状态，并记录 receipt / high-water。

任何一步失败都不会留下部分应用的批次。

### 4. 后端排空代次

后端状态包含三个独立纪元：

- `health_epoch`：健康探测观察次数，短时翻转只改变健康视图；
- `drain_epoch`：开始摘除时单调递增的栅栏；
- `admission_epoch`：显式重新准入后递增的新接纳代次。

`begin_backend_drain()` 后，`open_flow()` 的新流选择必定收到 `BACKEND_DRAINING`。
健康恢复事件不会把 `DRAINING` 改回 `HEALTHY`；使用旧 `drain_epoch` 调用
readmit 会得到 `STALE_DRAIN_EPOCH`。已在排空前排定的存量流可进入 drain grace，
但这不是新流选择，也不会回写新流的 `backend_generation`。

### 5. NAT 端口代次

`NatRegistry` 同时维护活跃映射和端口租约。端口释放后可经过 reclaim cooldown；再次
分配时 `allocation_epoch` 严格递增。旧同步批次中的 mapping 若携带较小 epoch，会被
`validate_entry()` 拒绝；即使端口数值完全相同，也不能把旧租户映射覆盖到新租户。

## 内存上限

`MemoryLimits` 默认值如下，均可在构造 `IpvsSyncValidator(MemoryLimits(...))` 时调整：

| 状态族 | 默认上限 | 容器 |
| --- | ---: | --- |
| 连接模板 `connection_templates` | 100,000 | `BoundedMap` |
| 同步批次回执 `sync_batches` | 10,000 | LRU `BoundedMap` + 序号高水位 |
| NAT 映射 `nat_mappings` | 65,536 | `BoundedMap` + 端口租约 |
| 等待流 `waiting_flows` | 10,000 | `BoundedMap` |
| 后端状态 `backends` | 1,024 | `BoundedMap` |
| Virtual service / director / tombstone / findings / decisions | 256 / 4,096 / 100,000 / 10,000 / 10,000 | `BoundedMap` / ring |

安全关键存储默认 `evict_on_full=False`：达到条目或字节上限时抛出
`CapacityExceeded`，而不是静默删除活跃流、映射或后端状态。批次回执等最近性缓存使用
LRU 淘汰，但单调序号高水位仍会阻止旧批次。`engine.memory_report()` 输出每个 store
的条目数、容量、估算字节、拒绝数和淘汰数。

## 快速运行

要求 Python 3.8+，仅标准库：

```bash
# 运行全部 unittest
python3 -m unittest discover -s tests -v

# 编译、测试并生成 artifacts/acceptance-report.json
./run_checks.sh

# 只运行经典事故演示
python3 -m ipvs_sync_validator demo

# 生成完整验收报告
python3 -m ipvs_sync_validator acceptance \
  --output artifacts/acceptance-report.json \
  --packets 1000000

# 判定真实压测或模型 SLO JSON
python3 -m ipvs_sync_validator check-slo \
  --input examples/slo-measurement.json
```

当前验收结果为 `PASS`：28 项场景 / 容量 / SLO 检查全部通过，34 个单元测试全部通过。
内置确定性 SLO 模型给出：

- 故障切换逻辑时延：`180 ms`（阈值 `<= 2000 ms`）；
- 切换丢包率：`30 / 1,000,000 = 0.00003`（阈值 `< 0.0001`，即 `< 0.01%`）；
- 硬化路径吞吐：基线的 `94.24%`（阈值 `>= 80%`）；
- P99 延迟增量：`8.20%`（阈值 `<= 12%`）。

这些吞吐 / P99 数值是对代次检查、序列号检查和有界 map 开销的**确定性容量模型**，
不是内核 IPVS 实测结果。生产验收应把 `iperf3`、`wrk`、内核 `ip_vs` 统计或观测
系统得到的真实测量填入 `SloMeasurement` / JSON，再由 `evaluate_slo()` 或
`check-slo` 命令判定。

## 编程接口

```python
from ipvs_sync_validator import (
    FiveTuple,
    IpvsSyncValidator,
    MemoryLimits,
    Packet,
    canonical_incident,
    run_acceptance,
)

# 直接运行题目描述的完整事故序列
incident = canonical_incident()
assert incident.passed
assert incident.engine.check_invariants() == []

# 生成机器可读验收报告
report = run_acceptance("artifacts/my-report.json", traffic_packets=1_000_000)
assert report["status"] == "PASS"

# 自定义更小内存上限
engine = IpvsSyncValidator(MemoryLimits(templates=10_000, nat_mappings=5_000))
engine.add_virtual_service(at=0, vs_id="vs-1", vip="10.0.0.1", port=80)
engine.add_backend(at=0, vs_id="vs-1", backend_id="be-1", address="10.1.0.1:80")
engine.register_director(at=0, vs_id="vs-1", director_id="d-1")
engine.elect_director(at=10, vs_id="vs-1", director_id="d-1")

flow = engine.open_flow(
    at=100,
    vs_id="vs-1",
    five_tuple=FiveTuple(src_port=51000),
    director_id="d-1",
    backend_id="be-1",
    tenant_id="tenant-a",
    nat_port=30001,
    client_isn=1000,
)

decision = engine.handle_packet(Packet(
    at=200,
    vs_id="vs-1",
    tuple=flow.key.tuple,
    flags="DATA",
    seq=1001,
    payload_bytes=128,
))
assert decision.allowed
```

## 目录结构

- `ipvs_sync_validator/models.py`：五元组、流身份、Director、Backend、NAT、批次、报文、决策模型；
- `ipvs_sync_validator/bounded.py`：`BoundedMap` 与 `MemoryLimits`；
- `ipvs_sync_validator/state.py`：控制面选举、后端排空、NAT 端口 epoch、流表/墓碑、批次收据；
- `ipvs_sync_validator/sync.py`：批次 canonical checksum；
- `ipvs_sync_validator/engine.py`：总编排器、报文/转发守卫、事务式批次提交和不变量审计；
- `ipvs_sync_validator/metrics.py`：SLO 阈值、百分位、确定性开销模型和丢包调度；
- `ipvs_sync_validator/scenario.py`：题目事故的 canonical 时间线、内存检查和验收报告；
- `ipvs_sync_validator/cli.py` / `__main__.py`：`demo`、`acceptance`、`check-slo`；
- `tests/`：单元 / 场景 / CLI 测试；
- `examples/slo-measurement.json`：SLO 输入示例；
- `artifacts/acceptance-report.json`：最近一次完整验收报告；
- `run_checks.sh`：一键检查入口。

## 向真实 IPVS 改造的映射

1. 为每个 virtual service 引入持久化 leader term / fencing token，并让同步消息携带该代次；
2. 连接模板增加全局不可变 `flow_id` 与 `incarnation`，五元组只作为索引；
3. 同步批次使用单调 sequence、batch ID、checksum 和两阶段预校验 / 提交；
4. 连接跟踪对 FIN/RST 使用 TCP 序列号窗口和关闭墓碑，拒绝旧代次控制报文；
5. NAT 端口分配增加 allocation epoch 与回收冷却，同步映射用 CAS 应用；
6. 后端摘除提交一个集群可见的 `drain_epoch`，所有 director 的新流选择先过该栅栏；
7. 为连接模板、批次、NAT、等待流和后端状态设置容量与驱逐 / 拒绝策略，并暴露水位指标；
8. 用真实故障注入测量切换时延、丢包率、吞吐和 P99，再用 `evaluate_slo()` 做门禁。

## 边界

本仓库是离线语义验证器，不替代真实 IPVS 内核模块、VRRP/Keepalived、Raft/etcd、
健康检查系统或网络压测。它通过确定性事件证明状态机规则和回归场景；真实系统还需要
持久化、共识、超时、重传、内核连接跟踪兼容和性能基准。
