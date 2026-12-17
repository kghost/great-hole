#include "PolicySelector.hpp"

#include <memory>

#include <boost/log/sources/record_ostream.hpp>
#include <boost/log/trivial.hpp>

#include "PolicyRegistry.hpp"

namespace gh::policy {

PolicySelector::PolicySelector(boost::asio::any_io_executor& executor, const PolicyRegistry& registry,
                               std::weak_ptr<SplitRule> vpnSplitRule,
                               std::weak_ptr<SplitRule> dnsCacheSplitRule)
    : _TreeTracker(
          std::make_shared<ProcessTreeTracker>(executor, registry, std::move(vpnSplitRule), std::move(dnsCacheSplitRule))) {}

auto PolicySelector::ResolveProcessPolicy(const ConnectionTracker::ConnectionKey& key)
    -> std::optional<std::shared_ptr<const Interface::ProcessPolicy>> {
  auto process = _FlowTracker.GetProcessForConnection(key);
  if (process.has_value()) {
    auto policy = _TreeTracker->GetPolicy(process.value());
    if (policy.has_value()) {
      BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
          << "ResolveProcessPolicy: key=" << key << " process=" << process.value() << " resolved to "
          << PolicyRuleToString(**policy) << " hasDnsPolicy=" << ((*policy)->DnsPolicy.has_value() ? "true" : "false");
      return policy;
    }
    BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
        << "ResolveProcessPolicy: key=" << key << " process=" << process.value() << " - no policy found";
    return std::nullopt;
  }
  BOOST_LOG_SEV(_Logger, boost::log::trivial::trace) << "ResolveProcessPolicy: key=" << key << " - no process found";
  return std::nullopt;
}

} // namespace gh::policy
