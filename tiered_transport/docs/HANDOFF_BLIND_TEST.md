# PAIR-System 跨机部署前性能预测 — 新机盲测交接手册（EMR / GNR / AMD）

本文档供**具备新云主机访问权限的另一台工作机**直接 `git pull` 后无缝接续推进 **P0 未见代际 / 跨厂商严格盲测**。

---

## 1. 当前冻结基线与已验证结果

* **主线定位**：大规模迁移/上线前的「单源零试跑」跨机性能投影与容量保护（零业务标签拟合）。
* **预测公式（冻结在 `model/evaluate_tiered_paper.py`，切勿在盲测前修改任何系数）**：
  - 周期比：$\hat{r}_{\text{cyc}} = (w_{\text{ret}} + w_{\text{fe}}) r_w + w_{\text{core}} r_{\text{co}} + w_{\text{bs}} r_{\text{br}} + w_{\text{mem}} r_{\text{mem}}$
  - 访存项 $r_{\text{mem}}$：源机 PMU 锚定 Hartstein 幂律（或按需 Tier-2 PEBS 层内曲线）× 同 ROI 实测 `MLP1/2/4/8` 并发插值 L2+ 超额延迟卷积；
  - 耗时投影：$\hat{D}_u(\text{tgt}) = D_u(\text{src}) \times \hat{r}_{\text{cyc}} \times \big(f_{\text{eff}}(\text{src}) / f_{\text{eff}}(\text{tgt})\big)$，等效主频按 `CORE_POWER` 周期权重取调和平均（源机缺 512-bit 计数且跨机降频差 $>50\text{ MHz}$ 时按需触发 Tier-3 短 PT 因果 1 ms 状态机）。
* **已冻结 3 代 Intel 开发集（`SPR` / `ICX` / `SKX`）成绩**：
  - 核心 `pubv3`（5 家族 / 7 配置 / 42 方向）：`cycles/unit` **`5.85%`**（`19/21`，遗憾 `0.57%`），`D_u` **`7.73%`**（家族均值 `8.43%`，严格优于全量常开 PEBS `8.27%`）；
  - 全新未见 DCPerf 2 家族零调参盲测（`SparkBench` OpenJDK 21 + `TaoBench` `--pipeline=32`，12 方向）：`cycles/unit` **`4.62%`**（`4.33%` / `4.90%`），`D_u` **`11.13%`**（`6.06%` / `16.21%`）；
  - 合并完整 **Meta DCPerf (ISCA '25) 6/6 全家桶 + LangChain Agent（7 家族 / 9 配置 / 54 方向）**：`cycles/unit` **`5.58%`**（全 9 配置均在 `2.15%–8.19%`，`SPR` 源机 `9/9 = 100%`），`D_u` **`8.49%`**（中位 `7.46%`）。

---

## 2. 在新云主机（EMR / GNR / AMD）上开展严格预注册盲测的 4 个步骤

> **铁律**：必须**先冻结探针与预测结果（Step 2）**，再在新机上跑真实业务采真值（Step 3），严禁看真值后再回头改公式或探针参数。

### Step 1：在新主机上跑一次 ~20 秒通用五轴探针

检查环境：需要 `gcc`（支持 `-O2 -march=x86-64 -pthread`）、`perf`（建议无密码 `sudo -n perf` 或 `perf_event_paranoid <= 0`）、推荐安装 `numactl` 并锁 `performance` 调频策略（若云主机虚拟化受限，如实记录实际 governor 即可）。

```bash
# 拉取本分支后，在新目标机（如 EMR / GNR / AMD）本地执行：
python3 tiered_transport/probes/run_probe_local.py --arch EMR --out /tmp/EMR_probe.json
```

**核验探针输出质量**：
1. `busy_info` 中 4 核背景负载均 `< 5%`；
2. `mem_mlp1_ns["262144"]` 应达到真 DRAM 延迟（通常 `85–130 ns`；**如果 GNR / AMD EPYC L3 超过 `256 MiB`**，如 384M/512M L3，请先确认 `l3_miss_share_of_l3 >= 0.70`，若不够则在单独记录中追加 `524288` / `1048576` KiB 尺寸点）；
3. `core_freq` 中 `core_int_4c / core_avx2_4c / core_avx512_4c` 的 `eff_freq_ghz` 非零且合理；
4. `sysfs_caches` 完整读出了 L1d / L2 / L3 容量（供 `E.get_cache_caps()` 使用）。

### Step 2：零业务试跑前，立即生成并签名冻结盲测预测值

把 `EMR_probe.json` 拷回控制机（或直接在新机仓库目录内执行）：

```bash
python3 tiered_transport/model/predict_new_host.py \
  --target-probe /tmp/EMR_probe.json \
  --out EMR_blind_predictions_frozen.json

sha256sum EMR_blind_predictions_frozen.json tiered_transport/model/evaluate_tiered_paper.py
```

这一步会直接利用仓库自带的 `reference_results/probes_5axis_v2/` 与 `reference_results/pubv3_dcperf6of6_9cfg/`，输出从 `SPR` / `ICX` / `SKX` 三个源机分别向新机投影的 **全部 9 个 DCPerf 6/6 + Agent 业务的 `cycles/unit` 与 `D_u` 预测值**，以及每个方向是否触发 Tier-2 PEBS / Tier-3 PT。

### Step 3：在新主机上采集真实业务真值（建议按易到难）

为避免同机干扰与 `runc` 污染，务必遵循与 `pubv3` 一致的容器隔离协议：
- **4 个空闲物理核**绑给被测服务容器（同 NUMA 节点）；客户端与外部依赖绑到独立物理核；
- **最容易最快先跑通的 4 个核心跨栈代表**（可先拿这 4 个做首轮盲测验收）：
  1. `video_av1_avx2` & `video_av1_native`（SVT-AV1，检验宽发射与 SIMD 降频）；
  2. `spark_bench`（见 `collector/host_dcperf_blind2.py`，只需 `cbs-offline:ubuntu22` / OpenJDK 21 + Spark 4.1.2 放 `/dev/shm`）；
  3. `tao_bench`（见 `collector/host_dcperf_blind2.py`，`--pipeline=32` 确定性键集，注意记录目标机是 `cgroup v1` 还是 `cgroup v2`）；
  4. `feedsim_2qps`（DCPerf 推荐排序 C++，高 MLP 代表）。
- **如果新机仅测目标侧真值（验证 `SPR/ICX/SKX → 新机` 单向预测）**：新机上**只需要**测 `native` `D_u`（3–4 轮稳态中位数）和 `cycles:u / units`、`instructions:u / units`（核验跨机指令数是否一致，防止运行时 CPUID 切到 AMX / AVX512-VNNI 等全新 ISA 路径导致指令数跳变！）。
- **如果新机还要当源机（双向验证 `新机 → SPR/ICX/SKX`）**：
  - **Intel EMR / GNR**：`tma_event_list_pass1("SPR")` 对应的 Top-Down 槽位事件（`slots:u, topdown-retiring:u, ...`）及 `l1d_pend_miss` / `mem_load_retired` 基本兼容，先跑一次 `perf stat` 核验所有硬件事件 `run_pct == 100.0%`；
  - **AMD Zen4 / Zen5**：TMA 与 `l1d_pend_miss` 事件名不同，需先做 AMD PMU 事件语义映射（切勿硬套 Intel 原始事件码 `r0728/r1828/r2028`）。

### Step 4：盲测揭晓与误差审计

把新机实测结果保存为与 `reference_results/pubv3_dcperf6of6_9cfg/SPR.json` 同格式的 `EMR_services.json` 后运行：

```bash
python3 tiered_transport/model/predict_new_host.py \
  --target-probe /tmp/EMR_probe.json \
  --target-services /tmp/EMR_services.json \
  --out EMR_blind_eval.json
```

**重点检查三项归因**：
1. 对比新机 vs SPR/ICX/SKX 的 `instructions / unit`：若某业务指令数变化 `> 5%`，说明触发了运行时 CPUID ISA 切换（如 AVX-512 VNNI / AMX），需单列标注为跨 ISA 边界；
2. 对比 `cgroup` `D_u` 与硬件 `cycles:u / f_eff`：若内核态占比 `D_k / (D_u + D_k) >= 30%` 且新旧机 cgroup 版本不同（v1 vs v2），需同时汇报 `cycles/unit` 与 `D_u`；
3. 检查 SPR→新机 在共享状态负载（FeedSim/MediaWiki）上的有符号残差符号，对照多 Tile/多 CCD 拓扑记录。

---

## 3. 已知物理边界（请务必在分析新机结果时保留）

1. **高系统调用负载的 Linux cgroup v1/v2 记账边界**：`TaoBench` 等内核态占 `50%–70%` CPU 的网络缓存服务，在 cgroup v1 与 v2 间存在 `15%–215%` 的 user/sys 归因漂移，硬件 `:u` 周期数不受影响。
2. **跨 ISA 动态分发边界**：若软件靠 CPUID 在新机上切到源机不支持的新指令集（如 AMX），指令数本身会变，超出现有同 ISA 物理输运假设。
3. **SPR 4-Tile EMIB 共享状态残差**：FeedSim / MediaWiki 在 `SPR → ICX` 存在约 `±12%` 残差，待同片/跨片绑核实验最终定性。
4. **被动 PEBS 窗长权衡**：短窗（`25 ms` / `4k` samples）在慢相切换上大幅优于全局直方图（`6.77 pp` vs `21.80 pp`），但长程全量环扫受有限窗长低估。
