#!/bin/bash
# Exit immediately if a command exits with a non-zero status
set -e

# --- System Configuration ---
CLIENT_CONTAINER="pqc_client"
PROXY_HOST="pqc_proxy"
PROXY_PORT="8080"
# Script này đóng vai trò Orchestrator. Dữ liệu chi tiết sẽ do Python ghi vào traffic_benchmark.csv
SAMPLES=20 # Giữ nguyên 20 samples để đảm bảo phương sai ổn định trong thống kê

# Configurations for real-world data collection
SCENARIOS=("Standard_WAN" "Ideal_LAN")
FILE_SIZES=("100M" "10M" "100K")
CRYPTO_MODES=("hybrid" "pqc" "classical")

echo "[*] Launching Advanced PQC Performance Evaluation Suite..."

# Function to clean up network configurations
cleanup_network() {
    docker exec -u root $CLIENT_CONTAINER tc qdisc del dev eth0 root 2>/dev/null || true
}

# Function to execute test cases
run_test_case() {
    local scenario=$1
    local size=$2
    local mode=$3
    
    echo "[+] Testing: $scenario | File: $size | Mode: $mode"

    for ((i=1; i<=$SAMPLES; i++)); do
        # Chỉ dùng bash để kích hoạt tải (Workload Generator)
        # Quá trình profile vi giây (microsecond) sẽ do tracemalloc và time.perf_counter() trong Python đảm nhiệm
        if ! docker exec $CLIENT_CONTAINER python3 src/client.py --action upload --target $PROXY_HOST:$PROXY_PORT --file "bench_${size}.tmp" --crypto_mode "$mode" > /dev/null 2>&1; then
            echo "[!] ERROR at iteration $i. Check container logs!"
            exit 1
        fi
        
        printf "\rProgress: %d/%d" "$i" "$SAMPLES"
    done
    echo ""
}

# --- SAMPLE FILE PREPARATION ---
echo "[*] Generating sample files of various sizes..."
docker exec $CLIENT_CONTAINER dd if=/dev/urandom of=/app/data/bench_100K.tmp bs=100K count=1 status=none
docker exec $CLIENT_CONTAINER dd if=/dev/urandom of=/app/data/bench_10M.tmp bs=1M count=10 status=none
docker exec $CLIENT_CONTAINER dd if=/dev/urandom of=/app/data/bench_100M.tmp bs=1M count=100 status=none

# --- BENCHMARK EXECUTION CYCLE ---

# 1. Ideal LAN Scenario (0ms delay)
cleanup_network
echo "[*] Simulating Ideal LAN..."
for size in "${FILE_SIZES[@]}"; do
    for mode in "${CRYPTO_MODES[@]}"; do
        run_test_case "Ideal_LAN" "$size" "$mode"
    done
done

# 2. Standard WAN Scenario (100ms delay)
cleanup_network
echo "[*] Simulating WAN: 100ms Latency..."
# Sử dụng NetEm để thêm trễ tại giao diện mạng của container
docker exec -u root $CLIENT_CONTAINER tc qdisc add dev eth0 root netem delay 100ms
for size in "${FILE_SIZES[@]}"; do
    for mode in "${CRYPTO_MODES[@]}"; do
        run_test_case "Standard_WAN" "$size" "$mode"
    done
done

cleanup_network
echo "[!] Benchmark Workload Complete."
echo "[i] Please collect the precise cryptographic metrics from /app/data/traffic_benchmark.csv"
