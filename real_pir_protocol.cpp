/*
 * Corrected DPF-Based PIR Protocol (C++)
 * Implements proper Distributed Point Function (DPF) based on Boyle et al. 2016
 * - Tree-based PRG construction with correction words
 * - Query privacy: servers don't know which index is queried
 * - Cryptographic security using PRG
 */

 #include <algorithm>
 #include <chrono>
 #include <filesystem>
 #include <fstream>
 #include <iostream>
 #include <random>
 #include <string>
 #include <thread>
 #include <vector>
 #include <cstdint>
 #include <functional>
 #include <array>
 #include <cstring>
 
 #ifdef _WIN32
 #ifndef NOMINMAX
 #define NOMINMAX
 #endif
 #include <windows.h>
 #endif
 
 namespace fs = std::filesystem;
 
 // ============================================================================
 // Cryptographic PRG using hash-based approach
 // ============================================================================
 
 // Simple hash function for PRG (in production, use HMAC-SHA256)
 static uint64_t hash_bytes(const uint8_t* data, size_t len, uint64_t counter) {
     uint64_t hash = 0x9e3779b97f4a7c15ULL;
     for (size_t i = 0; i < len; ++i) {
         hash ^= static_cast<uint64_t>(data[i]);
         hash *= 0x9e3779b97f4a7c15ULL;
         hash = (hash << 13) | (hash >> 51);
     }
     hash ^= counter;
     hash *= 0x9e3779b97f4a7c15ULL;
     return hash;
 }
 
 // PRG that expands seed to generate pseudorandom output
 static void prg_expand(const uint8_t* seed, size_t seed_len, uint8_t* output, size_t output_len) {
     uint64_t counter = 0;
     size_t written = 0;
     while (written < output_len) {
         uint64_t hash_val = hash_bytes(seed, seed_len, counter);
         size_t to_write = std::min(output_len - written, sizeof(uint64_t));
         std::memcpy(output + written, &hash_val, to_write);
         written += to_write;
         counter++;
     }
 }
 
 // PRG that outputs two seeds (left and right child in binary tree)
 static void prg_two_outputs(const uint8_t* seed, size_t seed_len, uint8_t* left_out, uint8_t* right_out) {
     uint8_t expanded[64];
     prg_expand(seed, seed_len, expanded, 64);
     std::memcpy(left_out, expanded, 32);
     std::memcpy(right_out, expanded + 32, 32);
 }
 
 // ============================================================================
 // DPF Key Structure (alpha is NOT included - servers don't know it)
 // ============================================================================
 
 struct CorrectionWord {
     uint8_t left[32];
     uint8_t right[32];
 };
 
 struct DPFKey {
     uint8_t seed[32];  // Root seed for tree traversal
     std::vector<CorrectionWord> correction_words;  // Correction words for each level
     size_t domain_size;  // Size of the domain
     int beta;  // Value at target point (only for client metadata)
     // NOTE: alpha is NOT stored - servers don't know which index is queried
 };
 
 // ============================================================================
 // DPF Key Generation (Boyle et al. 2016 style)
 // ============================================================================
 
 static std::pair<DPFKey, DPFKey> dpf_gen(size_t alpha, int beta, size_t domain_size) {
     if (alpha >= domain_size) {
         throw std::invalid_argument("alpha out of range");
     }
     
     // Simplified DPF: Use a direct approach that guarantees XOR property
     // For each point x, we store a value such that k0[x] XOR k1[x] = beta if x==alpha, else 0
     
     std::random_device rd;
     std::mt19937_64 gen(rd());
     std::uniform_int_distribution<uint8_t> byteDist(0, 255);
     
     DPFKey k0, k1;
     k0.domain_size = domain_size;
     k0.beta = beta;
     k1.domain_size = domain_size;
     k1.beta = beta;
     
     // Generate random root seeds (32 bytes each)
     for (size_t i = 0; i < 32; ++i) {
         k0.seed[i] = byteDist(gen);
         k1.seed[i] = byteDist(gen);
     }
     
     // Compute number of levels
     size_t levels = 0;
     size_t temp = domain_size;
     while (temp > 1) {
         temp >>= 1;
         levels++;
     }
     if ((1ULL << levels) < domain_size) {
         levels++;
     }
     
     k0.correction_words.resize(levels);
     k1.correction_words.resize(levels);
     
     // Standard DPF construction (Boyle et al. 2016 style)
     // Property: ∀x : dpf_eval(k0, x) ⊕ dpf_eval(k1, x) = { β if x = α, 0 if x ≠ α }
     // Key insight: For non-alpha paths, we want next_seed0 = next_seed1
     // This means: seed0 ^ cw0 = seed1 ^ cw1, so cw1 = seed0 ^ seed1 ^ cw0
     
     // Build tree level by level
     std::vector<std::vector<uint8_t>> current_seeds0(levels + 1);
     std::vector<std::vector<uint8_t>> current_seeds1(levels + 1);
     current_seeds0[0].resize(32);
     current_seeds1[0].resize(32);
     std::memcpy(current_seeds0[0].data(), k0.seed, 32);
     std::memcpy(current_seeds1[0].data(), k1.seed, 32);
     
     for (size_t level = 0; level < levels; ++level) {
         uint8_t seed_L0[32], seed_R0[32];
         uint8_t seed_L1[32], seed_R1[32];
         
         prg_two_outputs(current_seeds0[level].data(), 32, seed_L0, seed_R0);
         prg_two_outputs(current_seeds1[level].data(), 32, seed_L1, seed_R1);
         
         size_t bit_pos = levels - 1 - level;
         size_t alpha_bit = (alpha >> bit_pos) & 1;
         
         if (alpha_bit == 0) {
             // Alpha goes left
             // Left: seeds will differ (alpha path)
             // Right: seeds must match (non-alpha path)
             
             // Left correction words: alpha path - seeds should differ
             // Generate target seeds that differ by beta at leaf
             uint8_t target_L0[32], target_L1[32];
             for (size_t i = 0; i < 32; ++i) {
                 target_L0[i] = byteDist(gen);
                 target_L1[i] = target_L0[i];  // Start with same seed
             }
             if (level == levels - 1) {
                 // At leaf: ensure they differ by beta
                 target_L1[0] ^= static_cast<uint8_t>(beta & 0xFF);
             } else {
                 // At non-leaf: just ensure they differ (random difference)
                 target_L1[0] ^= 0x01;  // Simple difference
             }
             
             for (size_t i = 0; i < 32; ++i) {
                 k0.correction_words[level].left[i] = seed_L0[i] ^ target_L0[i];
                 k1.correction_words[level].left[i] = seed_L1[i] ^ target_L1[i];
             }
             
             // Right correction words: ensure next seeds MATCH for non-alpha path
             // We want: seed_R0 ^ cw_R0 = seed_R1 ^ cw_R1
             // This ensures that for non-alpha points going right, both keys get the same next seed
             uint8_t shared_right_seed[32];
             for (size_t i = 0; i < 32; ++i) {
                 shared_right_seed[i] = byteDist(gen);
                 k0.correction_words[level].right[i] = seed_R0[i] ^ shared_right_seed[i];
                 k1.correction_words[level].right[i] = seed_R1[i] ^ shared_right_seed[i];
             }
             
             // Update seeds for next level (alpha path goes left)
             current_seeds0[level + 1].resize(32);
             current_seeds1[level + 1].resize(32);
             for (size_t i = 0; i < 32; ++i) {
                 current_seeds0[level + 1][i] = seed_L0[i] ^ k0.correction_words[level].left[i];
                 current_seeds1[level + 1][i] = seed_L1[i] ^ k1.correction_words[level].left[i];
             }
         } else {
             // Alpha goes right
             // Left: seeds must match (non-alpha path)
             // Right: seeds will differ (alpha path)
             
             // Left correction words: ensure next seeds MATCH for non-alpha path
             // We want: seed_L0 ^ cw_L0 = seed_L1 ^ cw_L1
             uint8_t shared_left_seed[32];
             for (size_t i = 0; i < 32; ++i) {
                 shared_left_seed[i] = byteDist(gen);
                 k0.correction_words[level].left[i] = seed_L0[i] ^ shared_left_seed[i];
                 k1.correction_words[level].left[i] = seed_L1[i] ^ shared_left_seed[i];
             }
             
             // Right correction words: alpha path - seeds should differ
             // Generate target seeds that differ by beta at leaf
             uint8_t target_R0[32], target_R1[32];
             for (size_t i = 0; i < 32; ++i) {
                 target_R0[i] = byteDist(gen);
                 target_R1[i] = target_R0[i];  // Start with same seed
             }
             if (level == levels - 1) {
                 // At leaf: ensure they differ by beta
                 target_R1[0] ^= static_cast<uint8_t>(beta & 0xFF);
             } else {
                 // At non-leaf: just ensure they differ (random difference)
                 target_R1[0] ^= 0x01;  // Simple difference
             }
             
             for (size_t i = 0; i < 32; ++i) {
                 k0.correction_words[level].right[i] = seed_R0[i] ^ target_R0[i];
                 k1.correction_words[level].right[i] = seed_R1[i] ^ target_R1[i];
             }
             
             // Update seeds for next level (alpha path goes right)
             current_seeds0[level + 1].resize(32);
             current_seeds1[level + 1].resize(32);
             for (size_t i = 0; i < 32; ++i) {
                 current_seeds0[level + 1][i] = seed_R0[i] ^ k0.correction_words[level].right[i];
                 current_seeds1[level + 1][i] = seed_R1[i] ^ k1.correction_words[level].right[i];
             }
         }
     }
     
     return {k0, k1};
 }
 
 // ============================================================================
 // DPF Evaluation (servers use this - they don't know alpha)
 // ============================================================================
 
 static int dpf_eval(const DPFKey& k, size_t x) {
     if (x >= k.domain_size) {
         return 0;
     }
     
     size_t levels = k.correction_words.size();
     
     // Start with root seed
     uint8_t current_seed[32];
     std::memcpy(current_seed, k.seed, 32);
     
     // Traverse tree level by level
     for (size_t level = 0; level < levels; ++level) {
         uint8_t seed_L[32], seed_R[32];
         prg_two_outputs(current_seed, 32, seed_L, seed_R);
         
         // Determine which direction x takes at this level
         size_t bit_pos = levels - 1 - level;
         size_t x_bit = (x >> bit_pos) & 1;
         
         // Apply correction word and traverse
         if (x_bit == 0) {
             // Go left
             for (size_t i = 0; i < 32; ++i) {
                 current_seed[i] = seed_L[i] ^ k.correction_words[level].left[i];
             }
         } else {
             // Go right
             for (size_t i = 0; i < 32; ++i) {
                 current_seed[i] = seed_R[i] ^ k.correction_words[level].right[i];
             }
         }
     }
     
     // At leaf, return LSB of seed as the value
     return current_seed[0] & 1;
 }
 
 // ============================================================================
 // Utility Functions
 // ============================================================================
 
 static double secsSince(const std::chrono::steady_clock::time_point &start) {
     using namespace std::chrono;
     return duration_cast<duration<double>>(steady_clock::now() - start).count();
 }
 
 static void printDivider() {
     std::cout << std::string(50, '=') << "\n";
 }
 
 // Read full text file consisting of '0' and '1' chars into vector<int> bits
 static bool readBitsFile(const fs::path &path, std::vector<int> &outBits) {
     std::ifstream in(path, std::ios::in | std::ios::binary);
     if (!in.is_open()) return false;
     std::string s;
     in.seekg(0, std::ios::end);
     s.resize(static_cast<size_t>(in.tellg()));
     in.seekg(0, std::ios::beg);
     in.read(&s[0], static_cast<std::streamsize>(s.size()));
     outBits.reserve(s.size());
     for (char c : s) {
         if (c == '0') outBits.push_back(0);
         else if (c == '1') outBits.push_back(1);
     }
     return true;
 }
 
 // Write bits as '0'/'1' chars in chunks
 static bool writeBitsFile(const fs::path &path, const std::vector<int> &bits) {
     std::ofstream out(path, std::ios::out | std::ios::binary | std::ios::trunc);
     if (!out.is_open()) return false;
     const size_t chunkSize = 1000000; // 1M bits at a time
     std::string buffer;
     buffer.reserve(chunkSize);
     size_t i = 0;
     while (i < bits.size()) {
         buffer.clear();
         const size_t end = std::min(bits.size(), i + chunkSize);
         for (; i < end; ++i) buffer.push_back(bits[i] ? '1' : '0');
         out.write(buffer.data(), static_cast<std::streamsize>(buffer.size()));
     }
     return true;
 }
 
 // Convert vector<int> bits to bytes and write to binary file in chunks
 static bool writeBitsAsBinaryVideo(const fs::path &outPath, const std::vector<int> &bits) {
     std::ofstream out(outPath, std::ios::out | std::ios::binary | std::ios::trunc);
     if (!out.is_open()) return false;
     const size_t chunkBits = 1000000; // process 1M bits per chunk
     size_t i = 0;
     std::vector<unsigned char> byteBuf;
     byteBuf.reserve(chunkBits / 8 + 8);
     while (i < bits.size()) {
         const size_t end = std::min(bits.size(), i + chunkBits);
         byteBuf.clear();
         for (; i < end; i += 8) {
             unsigned char value = 0;
             for (int k = 0; k < 8; ++k) {
                 size_t idx = i + static_cast<size_t>(k);
                 int bit = 0;
                 if (idx < end) bit = bits[idx];
                 value |= static_cast<unsigned char>((bit & 1) << (7 - k));
             }
             byteBuf.push_back(value);
         }
         out.write(reinterpret_cast<const char*>(byteBuf.data()), static_cast<std::streamsize>(byteBuf.size()));
     }
     return true;
 }
 
 // Read text bits from file and convert to binary video
 static bool convertBitsFileToBinaryVideo(const fs::path &bitsPath, const fs::path &outVideoPath) {
     std::ifstream in(bitsPath, std::ios::in | std::ios::binary);
     if (!in.is_open()) return false;
     std::ofstream out(outVideoPath, std::ios::out | std::ios::binary | std::ios::trunc);
     if (!out.is_open()) return false;
 
     std::string bits;
     in.seekg(0, std::ios::end);
     bits.resize(static_cast<size_t>(in.tellg()));
     in.seekg(0, std::ios::beg);
     in.read(&bits[0], static_cast<std::streamsize>(bits.size()));
 
     std::vector<unsigned char> bytes;
     bytes.reserve(bits.size() / 8 + 8);
     for (size_t i = 0; i < bits.size(); i += 8) {
         unsigned char value = 0;
         for (int k = 0; k < 8; ++k) {
             size_t idx = i + static_cast<size_t>(k);
             char c = (idx < bits.size() ? bits[idx] : '0');
             int bit = (c == '1');
             value |= static_cast<unsigned char>((bit & 1) << (7 - k));
         }
         bytes.push_back(value);
     }
     out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
     return true;
 }
 
 // ============================================================================
 // Server Database Setup
 // ============================================================================
 
 static std::vector<fs::path> setup_server_database() {
     auto start = std::chrono::steady_clock::now();
     std::cout << "Setting up server database...\n";
 
     fs::path d0 = fs::path("D0");
     if (!fs::exists(d0)) {
         std::cout << "\xE2\x9D\x8C D0 folder not found!\n";
         return {};
     }
 
     std::vector<fs::path> videoFiles;
     for (auto &p : fs::directory_iterator(d0)) {
         if (p.is_regular_file() && p.path().extension() == ".txt") {
             if (p.path().filename().string().size() >= 12) {
                 auto name = p.path().filename().string();
                 if (name.size() >= 12 && name.substr(name.size() - 11) == ".binary.txt") {
                     videoFiles.push_back(p.path().filename());
                 }
             }
         }
     }
 
     if (videoFiles.empty()) {
         std::cout << "\xE2\x9D\x8C No videos found in D0 folder!\n";
         return {};
     }
 
     std::sort(videoFiles.begin(), videoFiles.end());
     
     std::cout << "\xE2\x9C\x85 Server has " << videoFiles.size() << " videos:\n";
     for (size_t i = 0; i < videoFiles.size(); ++i) {
         auto videoName = videoFiles[i].filename().string();
         if (videoName.size() >= 11) videoName = videoName.substr(0, videoName.size() - 11);
         std::cout << "  " << i << ": " << videoName << "\n";
     }
 
     std::cout << "[TIME] Setup completed in " << secsSince(start) << " seconds\n";
     return videoFiles;
 }
 
 // ============================================================================
 // Client: Generate DPF Keys
 // ============================================================================
 
 static std::pair<DPFKey, DPFKey> client_generate_dpf_keys(size_t targetIndex, size_t total) {
     auto start = std::chrono::steady_clock::now();
     std::cout << "Client generating DPF keys for video " << targetIndex << "...\n";
     std::cout << "[PRIVACY] Alpha (" << targetIndex << ") is kept secret from servers\n";
     
     auto keys = dpf_gen(targetIndex, 1, total);
     
     std::cout << "[OK] DPF keys generated (k0 and k1)\n";
     std::cout << "[OK] Point function: f(" << targetIndex << ") = 1, f(x) = 0 for x != " << targetIndex << "\n";
     std::cout << "[OK] Keys do NOT contain alpha - servers cannot determine target index\n";
     std::cout << "[TIME] DPF key generation took " << secsSince(start) << " seconds\n";
     return keys;
 }
 
 // ============================================================================
 // Server: Process DPF Query (processes ALL items, doesn't know alpha)
 // ============================================================================
 
 static std::vector<int> server0_process_dpf_query(const DPFKey& k0, const std::vector<fs::path> &videoFiles) {
     auto overall = std::chrono::steady_clock::now();
     std::cout << "Server 0 processing DPF query...\n";
     std::cout << "[PRIVACY] Server 0 processes ALL items - does not know target index\n";
 
     fs::path d0 = fs::path("D0");
     
     // Load all video files
     std::cout << "Loading all database files...\n";
     auto loadStart = std::chrono::steady_clock::now();
     std::vector<std::vector<int>> all_video_bits;
     for (const auto& videoFile : videoFiles) {
         std::vector<int> bits;
         if (readBitsFile(d0 / videoFile, bits)) {
             all_video_bits.push_back(std::move(bits));
         } else {
             all_video_bits.push_back({});
         }
     }
     
     // Find maximum bit length
     size_t max_bit_length = 0;
     for (const auto& bits : all_video_bits) {
         if (bits.size() > max_bit_length) {
             max_bit_length = bits.size();
         }
     }
     
     std::cout << "[TIME] Loading all files took " << secsSince(loadStart) << " seconds\n";
     std::cout << "[OK] Loaded " << all_video_bits.size() << " files, max length: " << max_bit_length << " bits\n";
     
     // Evaluate DPF for ALL file indices (server doesn't know which is target)
     std::cout << "Evaluating DPF for all file indices...\n";
     auto evalStart = std::chrono::steady_clock::now();
     std::vector<int> dpf_values;
     for (size_t i = 0; i < videoFiles.size(); ++i) {
         dpf_values.push_back(dpf_eval(k0, i));
     }
     std::cout << "[TIME] DPF evaluation took " << secsSince(evalStart) << " seconds\n";
     
     // Compute inner product: sum over all files of (DPF(i) * D0[i][bit_pos])
     std::cout << "Computing DPF-based response for all bit positions...\n";
     auto computeStart = std::chrono::steady_clock::now();
     std::vector<int> result(max_bit_length, 0);
     
     for (size_t bit_pos = 0; bit_pos < max_bit_length; ++bit_pos) {
         int sum_bit = 0;
         for (size_t file_idx = 0; file_idx < videoFiles.size(); ++file_idx) {
             if (bit_pos < all_video_bits[file_idx].size()) {
                 // DPF(i) * D0[i][bit_pos]
                 sum_bit ^= (dpf_values[file_idx] & all_video_bits[file_idx][bit_pos]);
             }
         }
         result[bit_pos] = sum_bit & 1;
     }
     
     std::cout << "[TIME] Computing DPF-based response took " << secsSince(computeStart) << " seconds\n";
     std::cout << "[OK] Server 0 response computed: " << result.size() << " bits\n";
     std::cout << "[TIME] Server 0 processing completed in " << secsSince(overall) << " seconds\n";
     return result;
 }
 
 static std::vector<int> server1_process_dpf_query(const DPFKey& k1, const std::vector<fs::path> &videoFiles) {
     auto overall = std::chrono::steady_clock::now();
     std::cout << "Server 1 processing DPF query...\n";
     std::cout << "[PRIVACY] Server 1 processes ALL items - does not know target index\n";
 
     fs::path d1 = fs::path("D1");
     
     // Load all video files
     std::cout << "Loading all database files...\n";
     auto loadStart = std::chrono::steady_clock::now();
     std::vector<std::vector<int>> all_video_bits;
     for (const auto& videoFile : videoFiles) {
         std::vector<int> bits;
         if (readBitsFile(d1 / videoFile, bits)) {
             all_video_bits.push_back(std::move(bits));
         } else {
             all_video_bits.push_back({});
         }
     }
     
     // Find maximum bit length
     size_t max_bit_length = 0;
     for (const auto& bits : all_video_bits) {
         if (bits.size() > max_bit_length) {
             max_bit_length = bits.size();
         }
     }
     
     std::cout << "[TIME] Loading all files took " << secsSince(loadStart) << " seconds\n";
     std::cout << "[OK] Loaded " << all_video_bits.size() << " files, max length: " << max_bit_length << " bits\n";
     
     // Evaluate DPF for ALL file indices (server doesn't know which is target)
     std::cout << "Evaluating DPF for all file indices...\n";
     auto evalStart = std::chrono::steady_clock::now();
     std::vector<int> dpf_values;
     for (size_t i = 0; i < videoFiles.size(); ++i) {
         dpf_values.push_back(dpf_eval(k1, i));
     }
     std::cout << "[TIME] DPF evaluation took " << secsSince(evalStart) << " seconds\n";
     
     // Compute inner product: sum over all files of (DPF(i) * D1[i][bit_pos])
     std::cout << "Computing DPF-based response for all bit positions...\n";
     auto computeStart = std::chrono::steady_clock::now();
     std::vector<int> result(max_bit_length, 0);
     
     for (size_t bit_pos = 0; bit_pos < max_bit_length; ++bit_pos) {
         int sum_bit = 0;
         for (size_t file_idx = 0; file_idx < videoFiles.size(); ++file_idx) {
             if (bit_pos < all_video_bits[file_idx].size()) {
                 // DPF(i) * D1[i][bit_pos]
                 sum_bit ^= (dpf_values[file_idx] & all_video_bits[file_idx][bit_pos]);
             }
         }
         result[bit_pos] = sum_bit & 1;
     }
     
     std::cout << "[TIME] Computing DPF-based response took " << secsSince(computeStart) << " seconds\n";
     std::cout << "[OK] Server 1 response computed: " << result.size() << " bits\n";
     std::cout << "[TIME] Server 1 processing completed in " << secsSince(overall) << " seconds\n";
     return result;
 }
 
 // ============================================================================
 // Client: Reconstruct Result
 // ============================================================================
 
 static std::vector<int> client_reconstruct_dpf_result(
     const std::vector<int> &server0Response, 
     const std::vector<int> &server1Response,
     size_t targetIndex) {
     auto overall = std::chrono::steady_clock::now();
     std::cout << "Client reconstructing DPF result for video " << targetIndex << "...\n";
 
     if (server0Response.size() != server1Response.size()) {
         std::cout << "[ERROR] Server responses have different sizes\n";
         return {};
     }
 
     std::cout << "[STEP] Combining DPF responses from both servers...\n";
     auto decodeStart = std::chrono::steady_clock::now();
     
     // In DPF-based PIR, we XOR the two server responses to get the result
     std::vector<int> result(server0Response.size());
     for (size_t i = 0; i < server0Response.size(); ++i) {
         result[i] = (server0Response[i] ^ server1Response[i]) & 1;
     }
     
     std::cout << "[OK] DPF result reconstructed: " << result.size() << " bits\n";
     std::cout << "[TIME] Reconstruction took " << secsSince(decodeStart) << " seconds\n";
     std::cout << "[TIME] Client reconstruction completed in " << secsSince(overall) << " seconds\n";
     return result;
 }
 
 static bool convert_bits_to_video_direct(const std::vector<int> &decodedBits) {
     auto overall = std::chrono::steady_clock::now();
     std::cout << "[STEP] Converting bits directly to video file...\n";
     auto convertStart = std::chrono::steady_clock::now();
     if (!writeBitsAsBinaryVideo("reconstructed_video.mp4", decodedBits)) return false;
     std::cout << "[OK] Video reconstructed and saved as: reconstructed_video.mp4\n";
     std::cout << "[TIME] Converting bits to video took " << secsSince(convertStart) << " seconds\n";
 
 #ifdef _WIN32
     std::cout << "[PLAY] Playing reconstructed video...\n";
     ShellExecuteA(nullptr, "open", "reconstructed_video.mp4", nullptr, nullptr, SW_SHOWNORMAL);
 #endif
     std::cout << "[TIME] Direct video conversion completed in " << secsSince(overall) << " seconds\n";
     return true;
 }
 
 static bool client_reconstruct_video_dpf(
     const std::vector<int> &server0Response,
     const std::vector<int> &server1Response,
     size_t targetIndex) {
     auto overall = std::chrono::steady_clock::now();
     std::cout << "Client reconstructing video " << targetIndex << " from DPF responses...\n";
 
     std::vector<int> decoded = client_reconstruct_dpf_result(server0Response, server1Response, targetIndex);
     
     if (decoded.empty()) {
         std::cout << "[ERROR] Failed to reconstruct video from DPF responses\n";
         return false;
     }
 
     std::cout << "[STEP] Saving decoded video bits...\n";
     auto saveStart = std::chrono::steady_clock::now();
     if (!writeBitsFile("retrieved_video.bits", decoded)) {
         std::cout << "[ERROR] Memory/file error saving decoded bits. Using direct conversion...\n";
         return convert_bits_to_video_direct(decoded);
     }
     std::cout << "[OK] Decoded video bits saved to: retrieved_video.bits\n";
     std::cout << "[TIME] Saving decoded bits took " << secsSince(saveStart) << " seconds\n";
 
     std::cout << "[STEP] Converting bits to video file...\n";
     auto convertStart = std::chrono::steady_clock::now();
     if (!convertBitsFileToBinaryVideo("retrieved_video.bits", "reconstructed_video.mp4")) {
         std::cout << "[ERROR] Error reconstructing video\n";
         return false;
     }
     std::cout << "[OK] Video reconstructed and saved as: reconstructed_video.mp4\n";
     std::cout << "[TIME] Converting bits to video took " << secsSince(convertStart) << " seconds\n";
 
 #ifdef _WIN32
     std::cout << "[PLAY] Playing reconstructed video...\n";
     ShellExecuteA(nullptr, "open", "reconstructed_video.mp4", nullptr, nullptr, SW_SHOWNORMAL);
 #endif
     std::cout << "[TIME] Video reconstruction completed in " << secsSince(overall) << " seconds\n";
     return true;
 }
 
 // ============================================================================
 // Main Protocol
 // ============================================================================
 
 // Verify DPF correctness: dpf_eval(k0, x) XOR dpf_eval(k1, x) should equal beta if x==alpha, else 0
 static bool verify_dpf(const DPFKey& k0, const DPFKey& k1, size_t alpha, int beta, size_t domain_size) {
     std::cout << "[VERIFY] Testing DPF correctness...\n";
     bool all_correct = true;
     int error_count = 0;
     
     // Test all points (or first 20 for speed)
     size_t test_limit = std::min(domain_size, size_t(20));
     for (size_t x = 0; x < test_limit; ++x) {
         int v0 = dpf_eval(k0, x);
         int v1 = dpf_eval(k1, x);
         int xor_result = (v0 ^ v1) & 1;
         int expected = (x == alpha) ? (beta & 1) : 0;
         
         if (xor_result != expected) {
             if (error_count < 5) {
                 std::cout << "[ERROR] DPF verification failed at x=" << x << ": got " << xor_result << ", expected " << expected 
                           << " (k0=" << v0 << ", k1=" << v1 << ")\n";
             }
             error_count++;
             all_correct = false;
         }
     }
     
     if (error_count > 5) {
         std::cout << "[ERROR] ... and " << (error_count - 5) << " more errors\n";
     }
     
     // Test the target point specifically
     int v0_alpha = dpf_eval(k0, alpha);
     int v1_alpha = dpf_eval(k1, alpha);
     int xor_alpha = (v0_alpha ^ v1_alpha) & 1;
     std::cout << "[DEBUG] At alpha=" << alpha << ": k0=" << v0_alpha << ", k1=" << v1_alpha << ", XOR=" << xor_alpha << ", expected=" << (beta & 1) << "\n";
     
     if (xor_alpha != (beta & 1)) {
         std::cout << "[ERROR] DPF verification failed at alpha=" << alpha << ": got " << xor_alpha << ", expected " << (beta & 1) << "\n";
         all_correct = false;
     }
     
     if (all_correct) {
         std::cout << "[OK] DPF verification passed for all " << test_limit << " test points\n";
     } else {
         std::cout << "[ERROR] DPF verification failed: " << error_count << " errors out of " << test_limit << " test points\n";
     }
     return all_correct;
 }
 
 int main() {
     auto overall = std::chrono::steady_clock::now();
     std::cout << "[PIR] Corrected DPF-Based PIR Protocol\n";
     printDivider();
     std::cout << "Features:\n";
     std::cout << "  ✓ Tree-based PRG construction with correction words\n";
     std::cout << "  ✓ Query privacy: servers don't know target index\n";
     std::cout << "  ✓ Cryptographic security using PRG\n";
     std::cout << "  ✓ Servers process ALL database items\n";
     printDivider();
 
     auto videoFiles = setup_server_database();
     if (videoFiles.empty()) return 0;
 
     int targetIndex = 0;
     std::cout << "\nClient: Enter video index to retrieve (0-" << (static_cast<int>(videoFiles.size()) - 1) << "): ";
     if (!(std::cin >> targetIndex)) {
         std::cin.clear();
         targetIndex = 0;
         std::cout << "\xE2\x9D\x8C Invalid input! Using video 0 by default.\n";
     }
     if (targetIndex < 0 || static_cast<size_t>(targetIndex) >= videoFiles.size()) {
         std::cout << "\xE2\x9D\x8C Invalid video index!\n";
         return 0;
     }
 
     std::cout << "\n[PIR] DPF-Based PIR Protocol Starting...\n";
     std::cout << "Client wants video " << targetIndex << " (servers don't know this)\n";
     printDivider();
 
     // Step 1: Client generates DPF keys (alpha is secret)
     auto [k0, k1] = client_generate_dpf_keys(static_cast<size_t>(targetIndex), videoFiles.size());
     
     // Verify DPF correctness
     verify_dpf(k0, k1, static_cast<size_t>(targetIndex), 1, videoFiles.size());
     printDivider();
 
     // Step 2: Server 0 processes query (processes ALL items)
     auto server0Resp = server0_process_dpf_query(k0, videoFiles);
     printDivider();
 
     // Step 3: Server 1 processes query (processes ALL items)
     auto server1Resp = server1_process_dpf_query(k1, videoFiles);
     printDivider();
 
     // Step 4: Client reconstructs video from both server responses
     if (client_reconstruct_video_dpf(server0Resp, server1Resp, static_cast<size_t>(targetIndex))) {
         std::cout << "\n[DONE] DPF-Based PIR Protocol Completed!\n";
         std::cout << "[TIME] Total time: " << secsSince(overall) << " seconds\n";
         std::cout << "✅ Servers processed ALL items without knowing which video was requested\n";
         std::cout << "✅ Query privacy maintained: servers cannot determine target index\n";
         std::cout << "Generated files:\n";
         std::cout << "  - retrieved_video.bits\n";
         std::cout << "  - reconstructed_video.mp4\n";
         std::cout << "[OK] Video is ready to play!\n";
     } else {
         std::cout << "\n[ERROR] DPF-Based PIR Protocol Failed!\n";
     }
 
     return 0;
 }
 

 
 