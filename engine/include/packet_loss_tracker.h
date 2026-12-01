#ifndef PACKET_LOSS_TRACKER_H
#define PACKET_LOSS_TRACKER_H

#include <cstdint>
#include <string>
#include <vector>
#include <deque>
#include <unordered_map>
#include <mutex>
#include <atomic>
#include "types.h"

namespace DPI {

// Range of bytes in a TCP segment for retransmission detection
struct TCPSegmentRange {
    uint32_t seq_start;
    uint32_t seq_end;      // seq_start + payload_length (or +1 for SYN/FIN)
    uint32_t payload_len;
    uint8_t flags;
    uint32_t ts_sec;
    uint32_t ts_usec;
};

// Per-flow TCP tracking state for directional loss & retransmission analysis
struct FlowLossState {
    FiveTuple tuple;
    
    // Client -> Server (Forward)
    uint32_t next_expected_seq_fwd = 0;
    bool fwd_initialized = false;
    std::deque<TCPSegmentRange> recent_segments_fwd;
    uint64_t fwd_segments = 0;
    uint64_t fwd_retransmissions = 0;
    uint64_t fwd_sequence_gaps = 0;
    uint64_t fwd_out_of_order = 0;

    // Server -> Client (Reverse)
    uint32_t next_expected_seq_rev = 0;
    bool rev_initialized = false;
    std::deque<TCPSegmentRange> recent_segments_rev;
    uint64_t rev_segments = 0;
    uint64_t rev_retransmissions = 0;
    uint64_t rev_sequence_gaps = 0;
    uint64_t rev_out_of_order = 0;
    
    // Aggregated for flow
    uint64_t total_tcp_segments() const { return fwd_segments + rev_segments; }
    uint64_t total_retransmissions() const { return fwd_retransmissions + rev_retransmissions; }
    uint64_t total_sequence_gaps() const { return fwd_sequence_gaps + rev_sequence_gaps; }
    double retransmission_rate() const {
        uint64_t total = total_tcp_segments();
        return total > 0 ? (static_cast<double>(total_retransmissions()) / total) * 100.0 : 0.0;
    }
};

// Summary snapshot of packet loss metrics
struct PacketLossSnapshot {
    uint64_t total_packets = 0;
    int64_t  capture_drops = -1;           // -1 means N/A (e.g. offline PCAP)
    double   capture_drop_rate = -1.0;     // -1.0 means N/A
    uint64_t tcp_segments = 0;
    uint64_t tcp_retransmissions = 0;
    double   tcp_retransmission_rate = 0.0;
    uint64_t tcp_sequence_gaps = 0;
    uint64_t tcp_out_of_order = 0;
    std::string severity = "NORMAL";       // NORMAL, LOW, MEDIUM, HIGH, CRITICAL
    std::string capture_source = "PCAP";   // LIVE or PCAP
};

// Thread-safe Packet Loss Tracker
class PacketLossTracker {
public:
    PacketLossTracker() = default;

    // Record an incoming packet
    void recordPacket(const FiveTuple& tuple,
                      uint32_t seq,
                      uint32_t ack,
                      uint8_t flags,
                      size_t payload_len,
                      uint32_t ts_sec,
                      uint32_t ts_usec,
                      bool is_fwd = true);

    // Update OS capture drops from live socket statistics
    void setCaptureDrops(uint64_t dropped, uint64_t total_reported);
    void setCaptureSource(const std::string& source) { capture_source_ = source; }

    // Get snapshot of metrics
    PacketLossSnapshot getSnapshot() const;

    // Per-flow query
    std::vector<std::pair<std::string, FlowLossState>> getTopLossFlows(size_t limit = 10) const;

    // Reset tracker
    void reset();

    // Helper to determine severity level based on rates
    static std::string calculateSeverity(double retransmission_rate, double capture_drop_rate);

private:
    mutable std::mutex mutex_;
    std::string capture_source_ = "PCAP";

    std::atomic<uint64_t> total_packets_{0};
    int64_t  capture_drops_{-1};
    double   capture_drop_rate_{-1.0};
    std::atomic<uint64_t> tcp_segments_{0};
    std::atomic<uint64_t> tcp_retransmissions_{0};
    std::atomic<uint64_t> tcp_sequence_gaps_{0};
    std::atomic<uint64_t> tcp_out_of_order_{0};

    std::unordered_map<FiveTuple, FlowLossState, FiveTupleHash> flow_states_;
    static constexpr size_t MAX_WINDOW_SEGMENTS = 64;
};

} // namespace DPI

#endif // PACKET_LOSS_TRACKER_H
