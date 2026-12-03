/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: benchmarks/bench_vault.cpp
    Purpose: Google Benchmark micro- and macro-benchmarks measuring CSV PII tokenization,
             64 KiB-padded AES-256-GCM encryption, 2-of-3 XOR erasure coding, and full egress offload.
*/

#include <benchmark/benchmark.h>
#include <chrono>
#include <filesystem>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "at_rest_crypto.hpp"
#include "kms_provider.hpp"
#include "tokenizer.hpp"
#include "vault_gateway.hpp"

namespace fs = std::filesystem;

//
// Benchmark Fixtures & Helpers
//

namespace {

/*!
 * @brief RAII temporary directory isolated per benchmark invocation.
 *
 * Creates a uniquely named directory under `std::filesystem::temp_directory_path()` and
 * recursively removes it on scope exit so benchmark runs leave no residual artifacts.
 */
class TempBenchDir {
public:
    //! Creates a fresh temporary directory tagged with @p tag and a random suffix.
    explicit TempBenchDir(const std::string& tag) {
        std::random_device rd;
        path_ = fs::temp_directory_path() / ("bv_bench_" + tag + "_" + std::to_string(rd()));
        fs::create_directories(path_);
    }

    //! Best-effort recursive cleanup of the temporary directory.
    ~TempBenchDir() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }

    //! Returns the absolute path to the temporary benchmark directory.
    const fs::path& path() const noexcept { return path_; }

private:
    fs::path path_; //!< Absolute path to the owned temporary directory
};

/*!
 * @brief No-op erasure shard backend used to isolate CPU/crypto costs from disk I/O.
 */
class NullShardBackend final : public vault_gateway::ErasureShardBackend {
public:
    //! Discards shard writes without touching disk.
    void write_shard(const fs::path&, std::size_t, const std::vector<uint8_t>&) override {}

    //! Always returns `std::nullopt` (no shards persisted).
    std::optional<std::vector<uint8_t>> read_shard(const fs::path&, std::size_t) override {
        return std::nullopt;
    }
};

/*!
 * @brief Generates an in-memory synthetic CBE transaction CSV string of @p rows records.
 * @param rows Number of transaction rows to synthesize.
 * @return Full CSV payload including header row.
 */
std::string make_synthetic_csv_string(std::size_t rows) {
    TempBenchDir tmp("seed");
    vault_gateway::GatewayEngine engine(tmp.path(), 2, nullptr, std::make_shared<NullShardBackend>());
    const fs::path csv_path = engine.generate_synthetic_cbe_batch(rows);
    std::ifstream in(csv_path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

} // namespace

//
// Microbenchmarks
//

/*!
 * @brief Benchmarks RFC 4180 CSV sanitization and HMAC-SHA256 PII tokenization throughput.
 * @param state Google Benchmark state (`range(0)` = row count).
 * @note Re-initializes a clean `TokenVault` while timing is paused so every iteration measures
 *       cold-cache tokenization rather than cached token hits.
 */
static void BM_TokenizeCsvBatch(benchmark::State& state) {
    const auto rows = static_cast<std::size_t>(state.range(0));
    const std::string raw_csv = make_synthetic_csv_string(rows);
    TempBenchDir dir("tok");
    auto kms = std::make_shared<vault_kms::LocalSoftwareKmsProvider>(dir.path() / "master.kek");

    for (auto _ : state) {
        // Exclude vault file cleanup and initialization from the timed region
        state.PauseTiming();
        const fs::path tok_file = dir.path() / "vault_tokens.enc";
        std::error_code ec;
        fs::remove(tok_file, ec);
        vault_token::TokenVault vault(tok_file, kms);
        state.ResumeTiming();

        vault_token::SanitizeStats stats{};
        std::string out = vault.sanitize_csv_batch(raw_csv, &stats);
        benchmark::DoNotOptimize(out);
        benchmark::ClobberMemory();
    }

    state.SetItemsProcessed(state.iterations() * static_cast<int64_t>(rows));
    state.SetBytesProcessed(state.iterations() * static_cast<int64_t>(raw_csv.size()));
}
BENCHMARK(BM_TokenizeCsvBatch)->Arg(1000)->Arg(10000)->Arg(50000)->Unit(benchmark::kMillisecond);

/*!
 * @brief Benchmarks 64 KiB CSPRNG bucket padding + AES-256-GCM envelope encryption (BVL2 + AAD).
 * @param state Google Benchmark state (`range(0)` = plaintext payload size in bytes).
 */
static void BM_EncryptEnvelope64KiB(benchmark::State& state) {
    const auto payload_bytes = static_cast<std::size_t>(state.range(0));
    std::string payload(payload_bytes, 'X');
    vault_crypto::SecretKey dek = vault_crypto::generate_key();

    for (auto _ : state) {
        auto env = vault_crypto::encrypt_envelope(payload, dek, /*pad_traffic=*/true, "vault_batch_bench.enc");
        benchmark::DoNotOptimize(env);
    }

    state.SetBytesProcessed(state.iterations() * static_cast<int64_t>(payload_bytes));
}
BENCHMARK(BM_EncryptEnvelope64KiB)
    ->Arg(64 * 1024)
    ->Arg(512 * 1024)
    ->Arg(2 * 1024 * 1024)
    ->Unit(benchmark::kMicrosecond);

/*!
 * @brief Benchmarks 2-of-3 XOR erasure coding shard splitting over contiguous ciphertext blobs.
 * @param state Google Benchmark state (`range(0)` = input blob size in bytes).
 */
static void BM_ErasureSplit2of3(benchmark::State& state) {
    const auto blob_bytes = static_cast<std::size_t>(state.range(0));
    std::vector<uint8_t> blob(blob_bytes, 0xA5);

    for (auto _ : state) {
        auto shards = vault_crypto::erasure_split_2of3(blob);
        benchmark::DoNotOptimize(shards);
    }

    state.SetBytesProcessed(state.iterations() * static_cast<int64_t>(blob_bytes));
}
BENCHMARK(BM_ErasureSplit2of3)
    ->Arg(256 * 1024)
    ->Arg(1024 * 1024)
    ->Arg(4 * 1024 * 1024)
    ->Unit(benchmark::kMicrosecond);

//
// End-to-End Pipeline Benchmark
//

/*!
 * @brief Benchmarks the complete bank egress offload pipeline (disk I/O, CSV tokenization,
 *        BVL3 AEAD encryption, RFC 3394 DEK wrap, erasure sharding, blind index, and audit chain).
 * @param state Google Benchmark state (`range(0)` = CSV row count).
 * @note Each iteration creates a fresh `GatewayEngine` directory with timing paused to avoid
 *       cross-iteration index growth skewing latency.
 */
static void BM_EndToEndOffloadPipeline(benchmark::State& state) {
    const auto rows = static_cast<std::size_t>(state.range(0));
    TempBenchDir seed_dir("e2e_seed");
    vault_gateway::GatewayEngine seed_engine(seed_dir.path());
    const fs::path csv_path = seed_engine.generate_synthetic_cbe_batch(rows);
    const auto csv_size = static_cast<int64_t>(fs::file_size(csv_path));

    for (auto _ : state) {
        // Isolate each run in a fresh gateway workspace outside the timed region
        state.PauseTiming();
        TempBenchDir run_dir("e2e_run");
        vault_gateway::GatewayEngine engine(run_dir.path());
        state.ResumeTiming();

        auto artifact = engine.prepare_encrypted_offload(csv_path);
        benchmark::DoNotOptimize(artifact);
    }

    state.SetItemsProcessed(state.iterations() * static_cast<int64_t>(rows));
    state.SetBytesProcessed(state.iterations() * csv_size);
}
BENCHMARK(BM_EndToEndOffloadPipeline)->Arg(1000)->Arg(10000)->Unit(benchmark::kMillisecond);