#pragma once

#include <expected>
#include <memory>
#include <optional>
#include <string>

#include <boost/asio.hpp>

#include "DnsCacheServiceMonitor.hpp"
#include "InterfaceWin32.hpp"
#include "Logger.hpp"
#include "PolicyRegistry.hpp"
#include "PolicySelector.hpp"
#include "ServiceBase.hpp"
#include "SplitRule.hpp"
#include "WinDivertFlowSniffer.hpp"

namespace gh::policy {

class PolicyEngine : public ServiceBase {
public:
  explicit PolicyEngine(boost::asio::any_io_executor executor, std::weak_ptr<SplitRule> vpnSplitRule,
                        std::weak_ptr<SplitRule> dnsCacheSplitRule = {});
  ~PolicyEngine() override;

  PolicyEngine(const PolicyEngine&) = delete;
  auto operator=(const PolicyEngine&) -> PolicyEngine& = delete;
  PolicyEngine(PolicyEngine&&) = delete;
  auto operator=(PolicyEngine&&) -> PolicyEngine& = delete;

  auto GetName() const -> std::string override { return "PolicyEngine"; }

  [[nodiscard]] auto GetPolicySelector() -> PolicySelector& { return _Selector; }

  void ClearPathRegistry();
  void AddPathPolicy(const std::string& path, const Interface::ProcessPolicy& policy);
  void RemovePathPolicy(const std::string& path);
  [[nodiscard]] auto GetAllPolicies() const -> std::unordered_map<std::string, Interface::ProcessPolicy>;
  auto AddProcessPolicy(Interface::ProcessSequence process, const Interface::ProcessPolicy& policy)
      -> std::expected<void, std::string>;
  auto LaunchWithPolicy(const std::string& imagePath, const std::optional<std::string>& commandLine,
                        const Interface::ProcessPolicy& policy) -> std::expected<Interface::ProcessSequence, std::string>;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  auto UpdateDnsCachePid(std::optional<Interface::ProcessId> pid) -> Omni::Fiber::Coroutine<void>;

  boost::asio::any_io_executor _Executor;
  PolicyRegistry _Registry;
  PolicySelector _Selector;
  std::shared_ptr<gh::WinDivertFlowSniffer> _Sniffer;
  std::shared_ptr<gh::windows::network::DnsCacheServiceMonitor> _DnsCacheMonitor;
  gh::base::ComponentLogger _Logger{boost::log::keywords::channel = "PolicyEngine"};
};

} // namespace gh::policy
