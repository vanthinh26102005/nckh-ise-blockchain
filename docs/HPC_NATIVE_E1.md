# Native E1–E4 harness trên HPC

Native adapter dùng cho `gate`, `prepare`, `preflight`, `e2-pilot`, `e2`, `e3`, `e4`.
Docker vẫn là mặc định. `e1` trong CLI là Path B; không dùng phase đó để chạy SP1 A/B.
Gate E1 đã chạy trên HPC ở revision `153b979`; phần mở rộng E2/E3/E4 mới được
kiểm tra offline, cần nghiệm thu runtime trong allocation trước campaign.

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
E2/E3/E4 còn khởi động anchor server hiện có tại `127.0.0.1:18546`, dùng đúng
`POLICY_MANIFEST` đã chuẩn bị và Anvil native. Server thuộc lifecycle của job;
health protocol-v2/registry và process identity được lưu trong `native-anchor.json`.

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

Sau A/B và runtime check của revision mới, E2 vẫn cần pilot CUDA
480 event/phút × 1 phút × 1 seed có receipt trước khi chạy paced
480 event/phút × 60 phút × 30 seed. E3 giữ 120 cell (4 mode × 30 seed), ledger
riêng từng cell; E4 giữ 80 screening + 270 confirmation, mỗi cell 4 epoch.
E3/E4 cần `prepare_scope=all` để tạo đủ 380 workload snapshot ngoài hai snapshot
A/B; catalog E1-only của 5857 không đủ cho E3/E4. Mỗi lần đổi revision phải có
gate, catalog/preflight/pilot matching theo guard; không đổi nhãn evidence cũ.

Python validators/analyzers và Rust E2 chấp nhận native process provenance thật,
kiểm source/host/job, PID/start ticks/UID/binary hash, endorsement AND hai org,
hai ledger trùng và Anvil31337. Snapshot offline không thay live ownership/cgroup
check trong allocation. E4 giữ snapshot A/B ở `preflight_ab`; topology allocation
hiện tại nằm trong `topologyEvidence` của từng raw record và shard manifest để
merge vẫn giữ đúng process evidence cho mỗi lượt.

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
