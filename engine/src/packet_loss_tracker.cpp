#include "packet_loss_tracker.h"
#include <algorithm>

namespace DPI {

void PacketLossTracker::recordPacket(const FiveTuple& tuple,
                                     uint32_t seq,
                                     uint32_t /*ack*/,
                                     uint8_t flags,
                                     size_t payload_len,
                                     uint32_t ts_sec,
                                     uint32_t ts_usec,
                                     bool is_fwd) {
    total_packets_++;

    // Only inspect TCP for retransmission and sequence gap tracking
    if (tuple.protocol != 6) {
        return;
    }

    uint32_t segment_len = static_cast<uint32_t>(payload_len);
    // SYN and FIN consume 1 sequence number each
    if (flags & 0x02) segment_len += 1; // SYN
    if (flags & 0x01) segment_len += 1; // FIN

    // Skip pure ACKs with 0 payload/flags for retransmission counting unless keep-alive
    if (segment_len == 0 && !(flags & (0x02 | 0x01 | 0x04))) {
        return;
    }

    tcp_segments_++;
    uint32_t seq_start = seq;
    uint32_t seq_end = seq + segment_len;

    std::lock_guard<std::mutex> lock(mutex_);
    
    // Find or create flow state (use normalized tuple for lookup)
    FiveTuple norm_tuple = tuple;
    bool direction_fwd = is_fwd;
    if (norm_tuple.src_ip > norm_tuple.dst_ip || 
        (norm_tuple.src_ip == norm_tuple.dst_ip && norm_tuple.src_port > norm_tuple.dst_port)) {
        norm_tuple = tuple.reverse();
        direction_fwd = !is_fwd;
    }

    auto& flow = flow_states_[norm_tuple];
    flow.tuple = norm_tuple;

    auto& next_expected = direction_fwd ? flow.next_expected_seq_fwd : flow.next_expected_seq_rev;
    auto& initialized = direction_fwd ? flow.fwd_initialized : flow.rev_initialized;
    auto& window = direction_fwd ? flow.recent_segments_fwd : flow.recent_segments_rev;
    auto& seg_count = direction_fwd ? flow.fwd_segments : flow.rev_segments;
    auto& retx_count = direction_fwd ? flow.fwd_retransmissions : flow.rev_retransmissions;
    auto& gap_count = direction_fwd ? flow.fwd_sequence_gaps : flow.rev_sequence_gaps;
    auto& ooo_count = direction_fwd ? flow.fwd_out_of_order : flow.rev_out_of_order;

    seg_count++;

    if (!initialized) {
        initialized = true;
        next_expected = seq_end;
        TCPSegmentRange seg{seq_start, seq_end, static_cast<uint32_t>(payload_len), flags, ts_sec, ts_usec};
        window.push_back(seg);
        return;
    }

    // Check if this segment is a retransmission (already observed sequence range)
    bool is_retransmission = false;
    for (const auto& past : window) {
        // If exact match or overlapping byte range
        if (seq_start == past.seq_start && seq_end == past.seq_end) {
            is_retransmission = true;
            break;
        }
        if (seq_start < past.seq_end && seq_end > past.seq_start) {
            is_retransmission = true;
            break;
        }
    }

    if (is_retransmission) {
        retx_count++;
        tcp_retransmissions_++;
    } else if (seq_start < next_expected) {
        // Sequence is less than next expected, but wasn't in recent window -> Out-of-order or old retransmission
        ooo_count++;
        tcp_out_of_order_++;
    } else if (seq_start > next_expected) {
        // Sequence gap! The sender skipped ahead of what was expected
        gap_count++;
        tcp_sequence_gaps_++;
        next_expected = seq_end;
    } else {
        // In order: advance expected sequence
        next_expected = seq_end;
    }

    // Add segment to recent sliding window
    TCPSegmentRange seg{seq_start, seq_end, static_cast<uint32_t>(payload_len), flags, ts_sec, ts_usec};
    window.push_back(seg);
    if (window.size() > MAX_WINDOW_SEGMENTS) {
        window.pop_front();
    }
}

void PacketLossTracker::setCaptureDrops(uint64_t dropped, uint64_t total_reported) {
    std::lock_guard<std::mutex> lock(mutex_);
    capture_drops_ = static_cast<int64_t>(dropped);
    if (total_reported > 0) {
        capture_drop_rate_ = (static_cast<double>(dropped) / static_cast<double>(total_reported)) * 100.0;
    } else {
        capture_drop_rate_ = 0.0;
    }
}

std::string PacketLossTracker::calculateSeverity(double retransmission_rate, double capture_drop_rate) {
    if (capture_drop_rate >= 5.0 || retransmission_rate >= 15.0) {
        return "CRITICAL";
    }
    if (capture_drop_rate >= 2.0 || retransmission_rate >= 7.0) {
        return "HIGH";
    }
    if (capture_drop_rate > 0.0 || retransmission_rate >= 3.0) {
        return "MEDIUM";
    }
    if (retransmission_rate >= 1.0) {
        return "LOW";
    }
    return "NORMAL";
}

PacketLossSnapshot PacketLossTracker::getSnapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    PacketLossSnapshot snap;
    snap.total_packets = total_packets_.load();
    snap.capture_drops = capture_drops_;
    snap.capture_drop_rate = capture_drop_rate_;
    snap.tcp_segments = tcp_segments_.load();
    snap.tcp_retransmissions = tcp_retransmissions_.load();
    
    if (snap.tcp_segments > 0) {
        snap.tcp_retransmission_rate = (static_cast<double>(snap.tcp_retransmissions) / snap.tcp_segments) * 100.0;
    } else {
        snap.tcp_retransmission_rate = 0.0;
    }

    snap.tcp_sequence_gaps = tcp_sequence_gaps_.load();
    snap.tcp_out_of_order = tcp_out_of_order_.load();
    snap.severity = calculateSeverity(snap.tcp_retransmission_rate, snap.capture_drop_rate);
    snap.capture_source = capture_source_;
    return snap;
}

std::vector<std::pair<std::string, FlowLossState>> PacketLossTracker::getTopLossFlows(size_t limit) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::pair<std::string, FlowLossState>> result;
    
    for (const auto& [tuple, flow] : flow_states_) {
        if (flow.total_retransmissions() > 0 || flow.total_sequence_gaps() > 0) {
            result.emplace_back(tuple.toString(), flow);
        }
    }

    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) {
        return a.second.total_retransmissions() > b.second.total_retransmissions();
    });

    if (result.size() > limit) {
        result.resize(limit);
    }
    return result;
}

void PacketLossTracker::reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    total_packets_ = 0;
    capture_drops_ = -1;
    capture_drop_rate_ = -1.0;
    tcp_segments_ = 0;
    tcp_retransmissions_ = 0;
    tcp_sequence_gaps_ = 0;
    tcp_out_of_order_ = 0;
    flow_states_.clear();
}

} // namespace DPI
