# Native E1 harness trên HPC

Native adapter dùng cho ba phase `gate`, `prepare`, `preflight` của SP1 E1.
Docker vẫn là mặc định. Native E2/E3/E4 chưa được hỗ trợ và bị từ chối trước khi
sinh job. `e1` trong CLI là Path B; không dùng phase đó để chạy SP1 A/B.

Trong config ngoài Git, giữ các giá trị Slurm đã xác nhận và đặt:

```json
{
  "container_runtime": "native",
  "native_tools": "/datastore/dungtrt/eudr-nckh/tools/native-topology-v1",
  "prepare_scope": "e1"
}
```

`native_tools` phải là bộ Fabric 2.5.16/Anvil 1.8.6 đã provision và kiểm checksum.
Adapter kiểm lại file trong `ready.json`; không tự cài Docker. Native services dùng
Gateway `127.0.0.1:18080`, Anvil `127.0.0.1:18545`; runner truyền các endpoint này
cho warmup, gate và A/B. Dùng cùng host/source/epoch cho prepare và preflight.

Quy trình dùng `scripts/hpc_jobs.py` và cách submit/collect trong
[HPC runbook](HPC_H200_TRI_RUNBOOK.md) giữ nguyên:

1. Chốt source thành một clean committed revision. Gate cũ từ patched source như
   5808 không đáp ứng điều kiện này và không được đổi nhãn thành formal.
2. Sinh/review/submit `gate`; kiểm proof, receipt và negative checks trước khi
   đưa `gate-manifest.json`/`gate-policy.json` vào config.
3. Sinh/review/submit `prepare` với `prepare_scope=e1`: tạo hai snapshot n=8/64
   và `catalog.json`, không dựng 380 workload E3/E4. Trỏ `policy_manifest` tới
   catalog mới; giữ `epoch_base` giống bước preflight.
4. Sinh/review/submit `preflight` với budget đủ cho **20 mẫu**:
   n=8/64 × CPU/CUDA × 5 lần. Runner A/B và receipt validator hiện có vẫn được
   dùng nguyên vẹn. Đọc `ab-preflight.json` cùng raw/accounting trước nghiệm thu.

Không build/prove trên login node. Mỗi job giữ topology flock, runtime riêng ngoài
checkout và quyền 0700/umask 077. Adapter kiểm PID/start ticks/UID/binary SHA256,
cgroup cùng allocation, cấu hình block có ba Raft consenters, ba orderer đang
active, hai tổ chức/peer có cùng ledger và endorsement AND hai org, Gateway
health và Anvil chain 31337. Evidence native dùng `fabricProcesses`, không giả
container ID/image. Process do job tạo luôn được dừng trong cleanup; ledger,
log và private identity vẫn nằm ở runtime để điều tra, không copy vào Git.

`output/native-topology.json` là observation topology, không tự chứng nhận proof
hoặc toàn campaign. `job-result.json` giữ `formalComplete=false` cho đến khi raw
evidence và analyzer được review. SDK aggregate vẫn gộp recursion và Groth16
wrapping; `groth16WrappingMs=null`, không suy wrap time bằng phép trừ hai lần chạy.

Job `5854` kiểm adapter bằng patched source, không tạo proof: live observation,
từ chối process identity cũ/endpoint sai và cleanup khi caller lỗi. Trạng thái
thực tế/log nằm ở [readiness report](reports/hpc_sp1_readiness_2026-10-25.md).
