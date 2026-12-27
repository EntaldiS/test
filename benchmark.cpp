#include <cryptopp/sosemanuk.h>
#include <cryptopp/hc128.h>
#include <cryptopp/rabbit.h>

#include <windows.h>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <vector>
#include <string>
#include <algorithm>
#include <cstring>

namespace fs = std::filesystem;
using Clock = std::chrono::high_resolution_clock;

constexpr uint8_t KEY[16] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                             0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10 };
constexpr uint8_t BASE_IV[16] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22,
                                 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00 };

void DeriveSegmentIV(const uint8_t base_iv[16], uint64_t segment_index, uint8_t out_iv[16]) {
    std::memcpy(out_iv, base_iv, 16);
    uint64_t low;
    std::memcpy(&low, out_iv, sizeof(uint64_t));
    low += segment_index;
    std::memcpy(out_iv, &low, sizeof(uint64_t));
}

template <typename CipherType>
void RunCipherBenchmark(const std::string& cipher_name,
                        const std::string& dataset_name,
                        const std::vector<std::vector<uint8_t>>& segments,
                        std::ofstream& csv) {
    if (segments.empty()) return;

    size_t total_bytes = 0;
    for (const auto& seg : segments) total_bytes += seg.size();
    double total_mb = static_cast<double>(total_bytes) / (1024.0 * 1024.0);

    // 1. Изолированный замер скорости внедрения нового IV (10 000 итераций)
    constexpr int SETUP_ITERS = 10000;
    uint8_t iv[16];
    CipherType cipher;

    auto t_setup_start = Clock::now();
    for (int i = 0; i < SETUP_ITERS; ++i) {
        DeriveSegmentIV(BASE_IV, i, iv);
        cipher.SetKeyWithIV(KEY, sizeof(KEY), iv, cipher.DefaultIVLength());
    }
    auto t_setup_end = Clock::now();
    double avg_setup_us = std::chrono::duration<double, std::micro>(t_setup_end - t_setup_start).count() / SETUP_ITERS;

    // 2. Раздельный замер на реальных HLS-сегментах (усреднение по 20 прогонам)
    constexpr int BENCH_RUNS = 20;
    double total_setup_ms = 0.0;
    double total_stream_ms = 0.0;

    // Рабочий буфер, чтобы не портить исходные сегменты между прогонами
    std::vector<std::vector<uint8_t>> work_segments = segments;

    for (int run = 0; run < BENCH_RUNS; ++run) {
        for (size_t idx = 0; idx < work_segments.size(); ++idx) {
            auto t0 = Clock::now();
            DeriveSegmentIV(BASE_IV, idx, iv);
            cipher.SetKeyWithIV(KEY, sizeof(KEY), iv, cipher.DefaultIVLength());
            auto t1 = Clock::now();

            cipher.ProcessData(work_segments[idx].data(), work_segments[idx].data(), work_segments[idx].size());
            auto t2 = Clock::now();

            total_setup_ms += std::chrono::duration<double, std::milli>(t1 - t0).count();
            total_stream_ms += std::chrono::duration<double, std::milli>(t2 - t1).count();
        }
    }

    double mean_setup_ms = total_setup_ms / BENCH_RUNS;
    double mean_stream_ms = total_stream_ms / BENCH_RUNS;
    double mean_total_ms = mean_setup_ms + mean_stream_ms;

    // Чистая скорость генерации битового потока (МБ/с)
    double pure_keystream_mbps = total_mb / (mean_stream_ms / 1000.0);
    // Итоговая пропускная способность с учетом смены IV на каждом сегменте (МБ/с и Мбит/с)
    double effective_mbps = total_mb / (mean_total_ms / 1000.0);
    double effective_megabits = effective_mbps * 8.0;
    // Доля накладных расходов на внедрение IV (%)
    double setup_overhead_pct = (mean_setup_ms / mean_total_ms) * 100.0;

    std::cout << std::left << std::setw(14) << dataset_name
              << " | " << std::setw(10) << cipher_name
              << " | Segs: " << std::setw(2) << segments.size()
              << " | IV Setup: " << std::fixed << std::setprecision(2) << std::setw(6) << avg_setup_us << " us"
              << " | Stream: " << std::setprecision(1) << std::setw(6) << pure_keystream_mbps << " MB/s"
              << " | Total: " << std::setw(6) << effective_mbps << " MB/s (" << std::setw(6) << effective_megabits << " Mbps)"
              << " | IV Overhead: " << std::setprecision(2) << setup_overhead_pct << "%\n";

    csv << dataset_name << ";"
        << cipher_name << ";"
        << segments.size() << ";"
        << std::fixed << std::setprecision(4) << total_mb << ";"
        << std::setprecision(3) << avg_setup_us << ";"
        << std::setprecision(2) << pure_keystream_mbps << ";"
        << std::setprecision(2) << effective_mbps << ";"
        << std::setprecision(2) << effective_megabits << ";"
        << std::setprecision(3) << setup_overhead_pct << "\n";
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    const fs::path base_dir = "C:/Users/User/Desktop/streamCiphers/videoSamples";

    if (!fs::exists(base_dir)) {
        std::cerr << "Не найдена папка: " << base_dir << "\n";
        return 1;
    }

    std::ofstream csv("benchmark_results.csv");
    csv << "Dataset;Cipher;Segments;Total_MB;Single_IV_Setup_us;Pure_Keystream_MBps;Effective_HLS_MBps;Effective_HLS_Mbps;IV_Overhead_pct\n";

    // Собираем и сортируем все подпапки hls_*
    std::vector<fs::path> datasets;
    for (const auto& entry : fs::directory_iterator(base_dir)) {
        if (entry.is_directory() && entry.path().filename().string().rfind("hls_", 0) == 0) {
            datasets.push_back(entry.path());
        }
    }
    std::sort(datasets.begin(), datasets.end());

    for (const auto& ds_path : datasets) {
        fs::path out_dir = ds_path / "output";
        if (!fs::exists(out_dir)) continue;

        std::string ds_name = ds_path.filename().string();

        // Загружаем все .ts сегменты из output в оперативную память, чтобы не мерить скорость SSD
        std::vector<fs::path> ts_files;
        for (const auto& f : fs::directory_iterator(out_dir)) {
            if (f.path().extension() == ".ts") {
                ts_files.push_back(f.path());
            }
        }
        std::sort(ts_files.begin(), ts_files.end());

        std::vector<std::vector<uint8_t>> segments;
        for (const auto& tf : ts_files) {
            std::ifstream in(tf, std::ios::binary);
            segments.emplace_back((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        }

        std::cout << "-------------------------------------------------------------------------------------------------------------\n";
        RunCipherBenchmark<CryptoPP::Sosemanuk::Encryption>("SOSEMANUK", ds_name, segments, csv);
        RunCipherBenchmark<CryptoPP::HC128::Encryption>("HC-128", ds_name, segments, csv);
        RunCipherBenchmark<CryptoPP::RabbitWithIV::Encryption>("Rabbit", ds_name, segments, csv);
    }

    std::cout << "\nГотово! Результаты сохранены в benchmark_results.csv\n";
    return 0;
}
