# SP1 6.4.0 GPU server and allocated devices

The patched SP1 client passes `SP1_GPU_SERVER_SOCKET_ID` separately from the
selected `CUDA_VISIBLE_DEVICES` entry. The stock 6.4.0 GPU server parses the
latter as an integer, so it cannot start with a MIG or GPU UUID. Use the paired
server patch `sp1-gpu-server-6.4.0-socket-id.patch` against upstream SP1 commit
`f66b4bff51d0ccff51d152e0f7f66b2ffedf3529` (tag `v6.4.0`). It preserves the
CUDA mask, uses the explicit numeric socket ID, and retains the original
numeric-mask fallback for unmodified clients.

Build in an isolated Linux CUDA environment with the upstream release
prerequisites (CUDA toolkit, Go and protoc): check the exact upstream commit,
apply the patch with `git apply --check` followed by `git apply`, and run
`cargo build --release --bin sp1-gpu-server`. Keep the stock executable, record
the patched source and executable hashes, and pin the executable in the job's
private SP1 home. Never overwrite a shared server executable or change the
allocated CUDA mask to obtain a numeric socket name.

For CUDA 12.9 or newer, also check and apply
`sp1-gpu-server-6.4.0-cuda129-nvtx.patch`: CUDA 12.9 removed the legacy
`nvToolsExt` library, while this SP1 release already includes NVTX3 headers.
Record the hash of each applied patch and verify the complete build on the
target CUDA host.

Local tests of the selection and launch do not establish that a GPU proof used
the allocated MIG device. Validate the paired binary, client, peer and device
inside the same allocation before using benchmark results.
