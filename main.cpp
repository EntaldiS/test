#define WIN32_LEAN_AND_MEAN
#include "httplib.h"
#include <cryptopp/sosemanuk.h>
#include <cryptopp/hc128.h>
#include <cryptopp/rabbit.h>

#include <windows.h>
#include <filesystem>
#include <fstream>
#include <vector>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>

namespace fs = std::filesystem;

// Выбирай любой из трех финалистов eSTREAM:
// CryptoPP::Sosemanuk::Encryption
// CryptoPP::HC128::Encryption
// CryptoPP::Rabbit::RabbitWithIV
using StreamCipher = CryptoPP::Sosemanuk::Encryption;

constexpr uint8_t KEY[16] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                             0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10 };
constexpr uint8_t BASE_IV[16] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22,
                                 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00 };

// Генерация уникального IV для сегмента: Base_IV + segment_index
void DeriveSegmentIV(const uint8_t base_iv[16], uint64_t segment_index, uint8_t out_iv[16]) {
    std::memcpy(out_iv, base_iv, 16);
    uint64_t low;
    std::memcpy(&low, out_iv, sizeof(uint64_t));
    low += segment_index;
    std::memcpy(out_iv, &low, sizeof(uint64_t));
}

// Шифрование/расшифрование одного сегмента в памяти
void ProcessSegmentData(uint64_t segment_index, std::vector<uint8_t>& data) {
    uint8_t seg_iv[16];
    DeriveSegmentIV(BASE_IV, segment_index, seg_iv);

    StreamCipher cipher;
    cipher.SetKeyWithIV(KEY, sizeof(KEY), seg_iv, cipher.DefaultIVLength());
    cipher.ProcessData(data.data(), data.data(), data.size());
}

// Вспомогательная функция: шифрует все seg_XXX.ts в папке в seg_XXX.enc
void EncryptAllSegments(const std::string& hls_dir) {
    for (const auto& entry : fs::directory_iterator(hls_dir)) {
        if (entry.path().extension() == ".ts") {
            std::string stem = entry.path().stem().string(); // например, "seg_005"
            uint64_t seg_idx = std::stoull(stem.substr(4));  // извлекаем номер 5

            std::ifstream in(entry.path(), std::ios::binary);
            std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

            ProcessSegmentData(seg_idx, buf);

            fs::path out_path = entry.path();
            out_path.replace_extension(".enc");
            std::ofstream out(out_path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(buf.data()), buf.size());
        }
    }
    std::cout << "Все сегменты успешно зашифрованы!\n";
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    const std::string hls_dir = "C:/Users/User/Desktop/streamCiphers/videoSamples/server hls"; //сейчас там 4к на 60 секунд

    // Раскомментируй один раз для шифрования нарезанных .ts файлов, потом закомментируй обратно:
     //EncryptAllSegments(hls_dir);

    httplib::Server svr;

    // 1. Главная страница с плеером hls.js
    svr.Get("/", [](const httplib::Request&, httplib::Response& res) {
        const char* html = R"(
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>eSTREAM HLS Streaming (Random Access)</title>
    <script src="/hls.min.js"></script>
    <style>
        body { background: #121212; color: #eee; font-family: sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; height: 100vh; margin: 0; }
        video { width: 80%; max-width: 960px; border-radius: 8px; background: #000; box-shadow: 0 8px 24px rgba(0,0,0,0.6); }
        .badge { margin-top: 12px; color: #4caf50; font-size: 14px; }
    </style>
</head>
<body>
    <video id="video" controls></video>
    <div class="badge">HLS-стриминг с посегментной расшифровкой eSTREAM (произвольный доступ в любую точку)</div>
    <script>
        var video = document.getElementById('video');
        var videoSrc = '/playlist.m3u8';
        if (Hls.isSupported()) {
            var hls = new Hls();
            hls.loadSource(videoSrc);
            hls.attachMedia(video);
        } else if (video.canPlayType('application/vnd.apple.mpegurl')) {
            video.src = videoSrc;
        }
    </script>
</body>
</html>
        )";
        res.set_content(html, "text/html; charset=UTF-8");
    });

    // 1.1. Отдача локального файла hls.min.js с диска
    svr.Get("/hls.min.js", [hls_dir](const httplib::Request&, httplib::Response& res) {
        std::ifstream in(hls_dir + "/hls.min.js", std::ios::binary);
        if (!in) { res.status = 404; return; }
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        res.set_content(content, "application/javascript");
    });


    // 2. Отдача плейлиста .m3u8
    svr.Get("/playlist.m3u8", [hls_dir](const httplib::Request&, httplib::Response& res) {
        std::ifstream in(hls_dir + "/playlist.m3u8");
        if (!in) { res.status = 404; return; }
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        res.set_content(content, "application/vnd.apple.mpegurl");
    });

    // 3. Расшифровка на лету запрошенного сегмента (например, /seg_014.ts)
    svr.Get(R"(/seg_(\d+)\.ts)", [hls_dir](const httplib::Request& req, httplib::Response& res) {
        std::string num_str = req.matches[1];
        uint64_t seg_idx = std::stoull(num_str);

        std::string enc_path = hls_dir + "/seg_" + num_str + ".enc";
        std::ifstream in(enc_path, std::ios::binary);
        if (!in) {
            res.status = 404;
            return;
        }

        std::vector<uint8_t> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        ProcessSegmentData(seg_idx, buf);

        res.set_header("Cache-Control", "no-store");
        res.set_content(reinterpret_cast<const char*>(buf.data()), buf.size(), "video/mp2t");
    });

    std::cout << "HLS-сервер запущен! Открой в браузере: http://127.0.1";
    svr.listen("127.0.0.1", 18080);


    return 0;
}
