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

auto PolicySelector::ResolveProcessPolicy(const ConnectionTracker::ConnectionKey& key) -> Interface::ProcessPolicy {
  auto process = _FlowTracker.GetProcessForConnection(key);
  if (process.has_value()) {
    auto policyOpt = _TreeTracker->GetPolicy(process.value());
    if (policyOpt.has_value()) {
      auto resolvedPolicy = std::move(policyOpt.value());
      if (const auto* splitRoute = std::get_if<Interface::SplitRoute>(&resolvedPolicy.Action)) {
        resolvedPolicy.Action = SplitRule::ResolveRoute(*splitRoute, key);
      }
      BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
          << "ResolveProcessPolicy: key=" << key << " process=" << process.value()
          << " resolved to action=" << PolicyActionToString(resolvedPolicy.Action)
          << " hasDnsPolicy=" << (resolvedPolicy.DnsPolicy.has_value() ? "true" : "false");
      return resolvedPolicy;
    } else {
      BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
          << "ResolveProcessPolicy: key=" << key << " process=" << process.value() << " - no policy found, defaulting to "
          << PolicyActionToString(Interface::ByPassRoute{});
      return Interface::ProcessPolicy{.Action = Interface::ByPassRoute{}};
    }
  } else {
    BOOST_LOG_SEV(_Logger, boost::log::trivial::trace)
        << "ResolveProcessPolicy: key=" << key << " - no process found, defaulting to "
        << PolicyActionToString(Interface::ByPassRoute{});
    return Interface::ProcessPolicy{.Action = Interface::ByPassRoute{}};
  }
}

} // namespace gh::policy
