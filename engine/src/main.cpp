#include <iostream>
#include <string>
#include <vector>
#include <memory>
#include <chrono>
#include <thread>
#include <atomic>
#include <csignal>
#include <fstream>
#include <algorithm>

#include "pcap_reader.h"
#include "packet_parser.h"
#include "live_capture.h"
#include "packet_loss_tracker.h"
#include "json_serializer.h"
#include "dpi_engine.h"
#include "ai_engine.h"

using namespace DPI;
using namespace PacketAnalyzer;

static std::atomic<bool> g_shutdown_requested{false};

void signalHandler(int /*signum*/) {
    g_shutdown_requested = true;
}

int main(int argc, char* argv[]) {
    std::signal(SIGINT, signalHandler);
    std::signal(SIGTERM, signalHandler);

    std::string mode = "none";
    std::string pcap_input;
    std::string live_interface;
    std::string pcap_output;
    std::string rules_file;
    bool json_mode = false;
    uint32_t threat_threshold = 70;
    int stats_interval_ms = 1000;
    int num_lbs = 2;
    int fps_per_lb = 2;

    std::vector<std::string> block_ips;
    std::vector<std::string> block_apps;
    std::vector<std::string> block_domains;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--list-interfaces") {
            auto ifaces = LiveCapture::getAvailableInterfaces();
            std::cout << JsonSerializer::serializeInterfaces(ifaces) << std::endl;
            return 0;
        } else if ((arg == "--pcap" || arg == "-p") && i + 1 < argc) {
            mode = "pcap";
            pcap_input = argv[++i];
        } else if ((arg == "--live" || arg == "-l") && i + 1 < argc) {
            mode = "live";
            live_interface = argv[++i];
        } else if (arg == "--json") {
            json_mode = true;
        } else if (arg == "--output-pcap" && i + 1 < argc) {
            pcap_output = argv[++i];
        } else if (arg == "--threat-threshold" && i + 1 < argc) {
            threat_threshold = static_cast<uint32_t>(std::stoi(argv[++i]));
        } else if (arg == "--stats-interval" && i + 1 < argc) {
            stats_interval_ms = std::stoi(argv[++i]);
        } else if (arg == "--rules" && i + 1 < argc) {
            rules_file = argv[++i];
        } else if (arg == "--block-ip" && i + 1 < argc) {
            block_ips.push_back(argv[++i]);
        } else if (arg == "--block-app" && i + 1 < argc) {
            block_apps.push_back(argv[++i]);
        } else if (arg == "--block-domain" && i + 1 < argc) {
            block_domains.push_back(argv[++i]);
        } else if (arg == "--lbs" && i + 1 < argc) {
            num_lbs = std::stoi(argv[++i]);
        } else if (arg == "--fps" && i + 1 < argc) {
            fps_per_lb = std::stoi(argv[++i]);
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "PacketIQ Engine v2.0 - AI-Powered DPI & Packet Loss Monitoring\n"
                      << "Usage:\n"
                      << "  " << argv[0] << " --list-interfaces\n"
                      << "  " << argv[0] << " --pcap <file.pcap> [options]\n"
                      << "  " << argv[0] << " --live <interface> [options]\n"
                      << "Options:\n"
                      << "  --json                     Output NDJSON stream to stdout\n"
                      << "  --output-pcap <path>       Save filtered traffic\n"
                      << "  --threat-threshold <0-100> Threat block threshold (default: 70)\n"
                      << "  --stats-interval <ms>      Live stats interval in ms (default: 1000)\n"
                      << "  --rules <file>             Load blocking rules file\n"
                      << "  --block-ip <ip>            Block IP\n"
                      << "  --block-app <app>          Block App\n"
                      << "  --block-domain <dom>       Block Domain\n";
            return 0;
        } else if (mode == "none" && arg.find(".pcap") != std::string::npos) {
            mode = "pcap";
            pcap_input = arg;
        }
    }

    if (mode == "none") {
        std::cerr << "Error: No mode specified. Use --live <interface> or --pcap <file.pcap> or --list-interfaces\n";
        if (json_mode) {
            std::cout << JsonSerializer::serializeError("INVALID_ARGS", "No capture mode specified") << std::endl;
        }
        return 1;
    }

    // Configure Engine
    DPIEngine::Config cfg;
    cfg.num_load_balancers = num_lbs;
    cfg.fps_per_lb = fps_per_lb;
    cfg.ai_threat_threshold = threat_threshold;
    cfg.rules_file = rules_file;
    cfg.ai_enabled = true;
    cfg.quiet = json_mode;

    auto engine = std::make_unique<DPIEngine>(cfg);
    if (!engine->initialize()) {
        std::cerr << "Failed to initialize DPI Engine\n";
        if (json_mode) {
            std::cout << JsonSerializer::serializeError("INIT_FAILED", "Failed to initialize DPI Engine") << std::endl;
        }
        return 1;
    }

    for (const auto& ip : block_ips) engine->blockIP(ip);
    for (const auto& app : block_apps) engine->blockApp(app);
    for (const auto& dom : block_domains) engine->blockDomain(dom);

    PacketLossTracker loss_tracker;
    loss_tracker.setCaptureSource(mode == "live" ? "LIVE" : "PCAP");

    std::ofstream out_pcap;
    if (!pcap_output.empty()) {
        out_pcap.open(pcap_output, std::ios::binary);
        if (out_pcap.is_open()) {
            PcapGlobalHeader gh{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
            out_pcap.write(reinterpret_cast<const char*>(&gh), sizeof(gh));
        }
    }

    if (json_mode) {
        std::cout << JsonSerializer::serializeInit(mode, mode == "live" ? live_interface : pcap_input, num_lbs * fps_per_lb, threat_threshold) << std::endl;
    }

    auto start_time = std::chrono::steady_clock::now();
    auto last_stats_time = start_time;
    uint64_t last_packets = 0;
    uint64_t last_bytes = 0;
    uint32_t packet_id = 0;
    uint64_t processed_bytes = 0;

    auto parse_ip = [](const std::string& ip) -> uint32_t {
        uint32_t res = 0;
        int oct = 0, sh = 0;
        for (char c : ip) {
            if (c == '.') { res |= (oct << sh); sh += 8; oct = 0; }
            else if (c >= '0' && c <= '9') { oct = oct * 10 + (c - '0'); }
        }
        res |= (oct << sh);
        return res;
    };

    if (mode == "live") {
        LiveCapture live;
        if (!live.open(live_interface)) {
            std::cerr << "[Error] " << live.getLastError() << std::endl;
            if (json_mode) {
                std::cout << JsonSerializer::serializeError("CAPTURE_OPEN_FAILED", live.getLastError()) << std::endl;
            }
            return 1;
        }

        if (!json_mode) {
            std::cout << "[PacketIQ Engine] Live monitoring started on " << live_interface << "...\n";
        }

        engine->start();
        RawPacket raw;
        ParsedPacket parsed;

        while (!g_shutdown_requested && live.isOpen()) {
            if (live.readNextPacket(raw, 50)) {
                processed_bytes += raw.data.size();
                if (PacketParser::parse(raw, parsed)) {
                    if (parsed.has_ip && (parsed.has_tcp || parsed.has_udp)) {
                        FiveTuple tuple;
                        tuple.src_ip = parse_ip(parsed.src_ip);
                        tuple.dst_ip = parse_ip(parsed.dest_ip);
                        tuple.src_port = parsed.src_port;
                        tuple.dst_port = parsed.dest_port;
                        tuple.protocol = parsed.protocol;

                        if (parsed.has_tcp) {
                            loss_tracker.recordPacket(tuple, parsed.seq_number, parsed.ack_number,
                                                     parsed.tcp_flags, parsed.payload_length,
                                                     raw.header.ts_sec, raw.header.ts_usec, true);
                        }

                        PacketJob job = engine->createPacketJob(raw, parsed, packet_id++);
                        auto& lb = engine->getLBManager()->getLBForPacket(job.tuple);
                        lb.getInputQueue().push(std::move(job));
                    }
                }
            }

            auto now = std::chrono::steady_clock::now();
            auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_stats_time).count();
            if (elapsed_ms >= stats_interval_ms) {
                uint64_t recv = 0, drop = 0;
                live.getCaptureStats(recv, drop);
                loss_tracker.setCaptureDrops(drop, recv + drop);

                const auto& stats = engine->getStats();
                uint64_t curr_pkts = packet_id;
                uint64_t curr_bytes = processed_bytes;

                double pps = (curr_pkts - last_packets) * 1000.0 / elapsed_ms;
                double bps = (curr_bytes - last_bytes) * 8000.0 / elapsed_ms;
                last_packets = curr_pkts;
                last_bytes = curr_bytes;
                last_stats_time = now;

                auto fp_stats = engine->getFPManager()->getAggregatedStats();
                auto loss_snap = loss_tracker.getSnapshot();

                std::vector<Connection> active_conns;
                for (int i = 0; i < engine->getFPManager()->getNumFPs(); ++i) {
                    auto fp_conns = engine->getFPManager()->getFP(i).getConnectionTracker().getAllConnections();
                    active_conns.insert(active_conns.end(), fp_conns.begin(), fp_conns.end());
                }

                if (json_mode) {
                    std::cout << JsonSerializer::serializeStats(
                        curr_pkts, curr_bytes,
                        loss_snap.tcp_segments > 0 ? loss_snap.tcp_segments : stats.tcp_packets.load(),
                        stats.udp_packets.load(),
                        curr_pkts, drop,
                        active_conns.size(), pps, bps) << "\n";

                    std::cout << JsonSerializer::serializePacketLoss(loss_snap, loss_tracker.getTopLossFlows(5)) << "\n";

                    if (!active_conns.empty()) {
                        std::cout << JsonSerializer::serializeFlows(active_conns, 50) << "\n";
                        for (const auto& conn : active_conns) {
                            if (conn.ai_result && conn.ai_result->threat_score >= threat_threshold) {
                                std::cout << JsonSerializer::serializeAlert(conn, *conn.ai_result) << "\n";
                            }
                        }
                    }

                    std::cout.flush();
                }
            }
        }

        live.close();
        engine->stop();
    } else if (mode == "pcap") {
        PcapReader reader;
        if (!reader.open(pcap_input)) {
            std::cerr << "[Error] Cannot open PCAP: " << pcap_input << std::endl;
            if (json_mode) {
                std::cout << JsonSerializer::serializeError("PCAP_OPEN_FAILED", "Cannot open PCAP file " + pcap_input) << std::endl;
            }
            return 1;
        }

        engine->start();
        RawPacket raw;
        ParsedPacket parsed;

        while (reader.readNextPacket(raw) && !g_shutdown_requested) {
            processed_bytes += raw.data.size();
            if (PacketParser::parse(raw, parsed)) {
                if (parsed.has_ip && (parsed.has_tcp || parsed.has_udp)) {
                    FiveTuple tuple;
                    tuple.src_ip = parse_ip(parsed.src_ip);
                    tuple.dst_ip = parse_ip(parsed.dest_ip);
                    tuple.src_port = parsed.src_port;
                    tuple.dst_port = parsed.dest_port;
                    tuple.protocol = parsed.protocol;

                    if (parsed.has_tcp) {
                        loss_tracker.recordPacket(tuple, parsed.seq_number, parsed.ack_number,
                                                 parsed.tcp_flags, parsed.payload_length,
                                                 raw.header.ts_sec, raw.header.ts_usec, true);
                    }

                    PacketJob job = engine->createPacketJob(raw, parsed, packet_id++);
                    auto& lb = engine->getLBManager()->getLBForPacket(job.tuple);
                    lb.getInputQueue().push(std::move(job));
                }
            }

            if (json_mode && (packet_id % 50 == 0)) {
                std::cout << JsonSerializer::serializePcapProgress(packet_id, processed_bytes, 0.0) << "\n";
                std::cout.flush();
            }
        }

        reader.close();
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        engine->stop();
    }

    const auto& stats = engine->getStats();
    auto fp_stats = engine->getFPManager()->getAggregatedStats();
    auto loss_snap = loss_tracker.getSnapshot();

    uint64_t final_pkts = packet_id > 0 ? packet_id : stats.total_packets.load();
    uint64_t final_bytes = processed_bytes > 0 ? processed_bytes : stats.total_bytes.load();

    if (json_mode) {
        std::vector<Connection> all_conns;
        for (int i = 0; i < engine->getFPManager()->getNumFPs(); ++i) {
            auto fp_conns = engine->getFPManager()->getFP(i).getConnectionTracker().getAllConnections();
            all_conns.insert(all_conns.end(), fp_conns.begin(), fp_conns.end());
        }

        std::cout << JsonSerializer::serializeStats(
            final_pkts, final_bytes,
            stats.tcp_packets.load() > 0 ? stats.tcp_packets.load() : loss_snap.tcp_segments,
            stats.udp_packets.load(),
            stats.forwarded_packets.load() > 0 ? stats.forwarded_packets.load() : final_pkts,
            stats.dropped_packets.load(),
            fp_stats.total_connections, 0.0, 0.0) << "\n";

        std::cout << JsonSerializer::serializePacketLoss(loss_snap, loss_tracker.getTopLossFlows(10)) << "\n";
        std::cout << JsonSerializer::serializeFlows(all_conns, 100) << "\n";

        for (const auto& conn : all_conns) {
            if (conn.ai_result && conn.ai_result->threat_score >= 40) {
                std::cout << JsonSerializer::serializeAlert(conn, *conn.ai_result) << "\n";
            }
        }
        std::cout.flush();
    } else {
        std::cout << engine->generateReport();
        std::cout << engine->generateClassificationReport();
        std::cout << "\n[Packet Loss & Retransmission Summary]\n"
                  << "  Source:             " << loss_snap.capture_source << "\n"
                  << "  TCP Segments:       " << loss_snap.tcp_segments << "\n"
                  << "  Retransmissions:    " << loss_snap.tcp_retransmissions << "\n"
                  << "  Retransmission Rate:" << loss_snap.tcp_retransmission_rate << "%\n"
                  << "  Sequence Gaps:      " << loss_snap.tcp_sequence_gaps << "\n"
                  << "  Out-of-order:       " << loss_snap.tcp_out_of_order << "\n"
                  << "  Loss Severity:      " << loss_snap.severity << "\n";
    }

    if (out_pcap.is_open()) {
        out_pcap.close();
    }

    return 0;
}
