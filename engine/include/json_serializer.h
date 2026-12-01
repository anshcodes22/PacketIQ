#ifndef JSON_SERIALIZER_H
#define JSON_SERIALIZER_H

#include <string>
#include <vector>
#include "types.h"
#include "packet_loss_tracker.h"
#include "live_capture.h"

namespace DPI {

class JsonSerializer {
public:
    static std::string escape(const std::string& str);

    static std::string serializeInterfaces(const std::vector<NetworkInterfaceInfo>& ifaces);

    static std::string serializeStats(uint64_t total_packets,
                                      uint64_t total_bytes,
                                      uint64_t tcp_packets,
                                      uint64_t udp_packets,
                                      uint64_t forwarded,
                                      uint64_t dropped,
                                      size_t active_flows,
                                      double pps,
                                      double bps);

    static std::string serializePacketLoss(const PacketLossSnapshot& loss,
                                           const std::vector<std::pair<std::string, FlowLossState>>& top_flows = {});

    static std::string serializeFlow(const Connection& conn, uint32_t flow_id);

    static std::string serializeFlows(const std::vector<Connection>& conns, size_t max_count = 50);

    static std::string serializeAlert(const Connection& conn, const AIResult& ai);

    static std::string serializePcapProgress(uint64_t processed_packets,
                                             uint64_t processed_bytes,
                                             double percent);

    static std::string serializeError(const std::string& code, const std::string& message);

    static std::string serializeInit(const std::string& mode,
                                     const std::string& target,
                                     int threads,
                                     uint32_t threat_threshold);
};

} // namespace DPI

#endif // JSON_SERIALIZER_H
