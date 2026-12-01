#include "json_serializer.h"
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <chrono>

namespace DPI {

std::string JsonSerializer::escape(const std::string& str) {
    std::ostringstream ss;
    for (char c : str) {
        switch (c) {
            case '"':  ss << "\\\""; break;
            case '\\': ss << "\\\\"; break;
            case '\b': ss << "\\b";  break;
            case '\f': ss << "\\f";  break;
            case '\n': ss << "\\n";  break;
            case '\r': ss << "\\r";  break;
            case '\t': ss << "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    ss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                } else {
                    ss << c;
                }
        }
    }
    return ss.str();
}

std::string JsonSerializer::serializeInterfaces(const std::vector<NetworkInterfaceInfo>& ifaces) {
    std::ostringstream ss;
    ss << "{\"type\":\"interfaces\",\"interfaces\":[";
    for (size_t i = 0; i < ifaces.size(); ++i) {
        if (i > 0) ss << ",";
        const auto& iface = ifaces[i];
        ss << "{"
           << "\"name\":\"" << escape(iface.name) << "\","
           << "\"ip\":\"" << escape(iface.ip_address) << "\","
           << "\"mac\":\"" << escape(iface.mac_address) << "\","
           << "\"is_up\":" << (iface.is_up ? "true" : "false") << ","
           << "\"is_loopback\":" << (iface.is_loopback ? "true" : "false") << ","
           << "\"mtu\":" << iface.mtu
           << "}";
    }
    ss << "]}";
    return ss.str();
}

std::string JsonSerializer::serializeStats(uint64_t total_packets,
                                          uint64_t total_bytes,
                                          uint64_t tcp_packets,
                                          uint64_t udp_packets,
                                          uint64_t forwarded,
                                          uint64_t dropped,
                                          size_t active_flows,
                                          double pps,
                                          double bps) {
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(2);
    ss << "{"
       << "\"type\":\"stats\","
       << "\"total_packets\":" << total_packets << ","
       << "\"total_bytes\":" << total_bytes << ","
       << "\"tcp_packets\":" << tcp_packets << ","
       << "\"udp_packets\":" << udp_packets << ","
       << "\"forwarded_packets\":" << forwarded << ","
       << "\"dropped_packets\":" << dropped << ","
       << "\"active_flows\":" << active_flows << ","
       << "\"pps\":" << pps << ","
       << "\"bps\":" << bps
       << "}";
    return ss.str();
}

std::string JsonSerializer::serializePacketLoss(const PacketLossSnapshot& loss,
                                               const std::vector<std::pair<std::string, FlowLossState>>& top_flows) {
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(2);
    ss << "{"
       << "\"type\":\"packet_loss\","
       << "\"capture_source\":\"" << escape(loss.capture_source) << "\","
       << "\"total_packets\":" << loss.total_packets << ",";

    if (loss.capture_drops < 0) {
        ss << "\"capture_drops\":null,"
           << "\"capture_drop_rate\":null,";
    } else {
        ss << "\"capture_drops\":" << loss.capture_drops << ","
           << "\"capture_drop_rate\":" << loss.capture_drop_rate << ",";
    }

    ss << "\"tcp_segments\":" << loss.tcp_segments << ","
       << "\"tcp_retransmissions\":" << loss.tcp_retransmissions << ","
       << "\"tcp_retransmission_rate\":" << loss.tcp_retransmission_rate << ","
       << "\"tcp_sequence_gaps\":" << loss.tcp_sequence_gaps << ","
       << "\"tcp_out_of_order\":" << loss.tcp_out_of_order << ","
       << "\"severity\":\"" << escape(loss.severity) << "\",";

    ss << "\"top_flows\":[";
    for (size_t i = 0; i < top_flows.size(); ++i) {
        if (i > 0) ss << ",";
        const auto& [name, state] = top_flows[i];
        ss << "{"
           << "\"flow\":\"" << escape(name) << "\","
           << "\"segments\":" << state.total_tcp_segments() << ","
           << "\"retransmissions\":" << state.total_retransmissions() << ","
           << "\"sequence_gaps\":" << state.total_sequence_gaps() << ","
           << "\"retransmission_rate\":" << state.retransmission_rate()
           << "}";
    }
    ss << "]}";
    return ss.str();
}

std::string JsonSerializer::serializeFlow(const Connection& conn, uint32_t flow_id) {
    auto parse_ip = [](uint32_t ip) -> std::string {
        std::ostringstream oss;
        oss << ((ip >> 0) & 0xFF) << "."
            << ((ip >> 8) & 0xFF) << "."
            << ((ip >> 16) & 0xFF) << "."
            << ((ip >> 24) & 0xFF);
        return oss.str();
    };

    std::ostringstream ss;
    ss << std::fixed << std::setprecision(2);

    auto dur_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        conn.last_seen - conn.first_seen).count();
    double duration_sec = dur_ms / 1000.0;

    std::string app_str = appTypeToString(conn.app_type);
    uint32_t threat_score = conn.ai_result ? conn.ai_result->threat_score : 0;
    std::string threat_level = conn.ai_result ? conn.ai_result->threat_level : "NORMAL";
    std::string attack_type = conn.ai_result ? conn.ai_result->attack_type : "BENIGN";
    std::string rationale = conn.ai_result ? conn.ai_result->rationale : "Normal baseline";

    ss << "{"
       << "\"flow_id\":" << flow_id << ","
       << "\"src_ip\":\"" << parse_ip(conn.tuple.src_ip) << "\","
       << "\"src_port\":" << conn.tuple.src_port << ","
       << "\"dst_ip\":\"" << parse_ip(conn.tuple.dst_ip) << "\","
       << "\"dst_port\":" << conn.tuple.dst_port << ","
       << "\"protocol\":" << static_cast<int>(conn.tuple.protocol) << ","
       << "\"protocol_name\":\"" << (conn.tuple.protocol == 6 ? "TCP" : (conn.tuple.protocol == 17 ? "UDP" : "OTHER")) << "\","
       << "\"application\":\"" << escape(app_str) << "\","
       << "\"sni\":\"" << escape(conn.sni) << "\","
       << "\"packets_in\":" << conn.packets_in << ","
       << "\"packets_out\":" << conn.packets_out << ","
       << "\"total_packets\":" << (conn.packets_in + conn.packets_out) << ","
       << "\"bytes_in\":" << conn.bytes_in << ","
       << "\"bytes_out\":" << conn.bytes_out << ","
       << "\"total_bytes\":" << (conn.bytes_in + conn.bytes_out) << ","
       << "\"duration_sec\":" << duration_sec << ","
       << "\"state\":\"" << (conn.state == ConnectionState::BLOCKED ? "BLOCKED" : "ACTIVE") << "\","
       << "\"threat_score\":" << threat_score << ","
       << "\"threat_level\":\"" << escape(threat_level) << "\","
       << "\"attack_type\":\"" << escape(attack_type) << "\","
       << "\"rationale\":\"" << escape(rationale) << "\""
       << "}";
    return ss.str();
}

std::string JsonSerializer::serializeFlows(const std::vector<Connection>& conns, size_t max_count) {
    std::ostringstream ss;
    ss << "{\"type\":\"flows\",\"flows\":[";
    size_t count = std::min(conns.size(), max_count);
    for (size_t i = 0; i < count; ++i) {
        if (i > 0) ss << ",";
        ss << serializeFlow(conns[i], static_cast<uint32_t>(i + 1));
    }
    ss << "]}";
    return ss.str();
}

std::string JsonSerializer::serializeAlert(const Connection& conn, const AIResult& ai) {
    auto parse_ip = [](uint32_t ip) -> std::string {
        std::ostringstream oss;
        oss << ((ip >> 0) & 0xFF) << "."
            << ((ip >> 8) & 0xFF) << "."
            << ((ip >> 16) & 0xFF) << "."
            << ((ip >> 24) & 0xFF);
        return oss.str();
    };

    std::ostringstream ss;
    ss << "{"
       << "\"type\":\"alert\","
       << "\"threat\":{"
       << "\"src_ip\":\"" << parse_ip(conn.tuple.src_ip) << "\","
       << "\"src_port\":" << conn.tuple.src_port << ","
       << "\"dst_ip\":\"" << parse_ip(conn.tuple.dst_ip) << "\","
       << "\"dst_port\":" << conn.tuple.dst_port << ","
       << "\"protocol\":" << static_cast<int>(conn.tuple.protocol) << ","
       << "\"application\":\"" << escape(appTypeToString(ai.predicted_app)) << "\","
       << "\"sni\":\"" << escape(conn.sni) << "\","
       << "\"threat_score\":" << ai.threat_score << ","
       << "\"threat_level\":\"" << escape(ai.threat_level) << "\","
       << "\"attack_type\":\"" << escape(ai.attack_type) << "\","
       << "\"decision\":\"" << escape(ai.decision) << "\","
       << "\"rationale\":\"" << escape(ai.rationale) << "\","
       << "\"xai_drivers\":[";
    for (size_t i = 0; i < ai.xai_drivers.size(); ++i) {
        if (i > 0) ss << ",";
        ss << "\"" << escape(ai.xai_drivers[i]) << "\"";
    }
    ss << "]}}";
    return ss.str();
}

std::string JsonSerializer::serializePcapProgress(uint64_t processed_packets,
                                                 uint64_t processed_bytes,
                                                 double percent) {
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(1);
    ss << "{"
       << "\"type\":\"pcap_progress\","
       << "\"processed_packets\":" << processed_packets << ","
       << "\"processed_bytes\":" << processed_bytes << ","
       << "\"percentage\":" << percent
       << "}";
    return ss.str();
}

std::string JsonSerializer::serializeError(const std::string& code, const std::string& message) {
    std::ostringstream ss;
    ss << "{"
       << "\"type\":\"error\","
       << "\"code\":\"" << escape(code) << "\","
       << "\"message\":\"" << escape(message) << "\""
       << "}";
    return ss.str();
}

std::string JsonSerializer::serializeInit(const std::string& mode,
                                         const std::string& target,
                                         int threads,
                                         uint32_t threat_threshold) {
    std::ostringstream ss;
    ss << "{"
       << "\"type\":\"init\","
       << "\"mode\":\"" << escape(mode) << "\","
       << "\"target\":\"" << escape(target) << "\","
       << "\"threads\":" << threads << ","
       << "\"threat_threshold\":" << threat_threshold
       << "}";
    return ss.str();
}

} // namespace DPI
