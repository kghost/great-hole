#include "WfpInspector.hpp"

#include <fwpmu.h>
#include <gtest/gtest.h>

namespace gh {
namespace {

TEST(WfpInspectorTest, FormatsGuidUppercaseBraced) {
  constexpr GUID kTestGuid = {0x1234ABCD, 0x0001, 0x0002, {0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A}};
  EXPECT_EQ(FormatGuid(kTestGuid), "{1234ABCD-0001-0002-0304-05060708090A}");
}

TEST(WfpInspectorTest, ResolvesKnownAndUnknownLayerNames) {
  EXPECT_EQ(GetWfpLayerDisplayName(FWPM_LAYER_OUTBOUND_IPPACKET_V4), "FWPM_LAYER_OUTBOUND_IPPACKET_V4");
  EXPECT_EQ(GetWfpLayerDisplayName(FWPM_LAYER_OUTBOUND_IPPACKET_V6), "FWPM_LAYER_OUTBOUND_IPPACKET_V6");
  EXPECT_EQ(GetWfpLayerDisplayName(FWPM_LAYER_ALE_CONNECT_REDIRECT_V4), "FWPM_LAYER_ALE_CONNECT_REDIRECT_V4");

  constexpr GUID kUnknownGuid = {0xAAAAAAAA, 0xBBBB, 0xCCCC, {0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44}};
  EXPECT_EQ(GetWfpLayerDisplayName(kUnknownGuid), "{AAAAAAAA-BBBB-CCCC-DDEE-FF0011223344}");
}

TEST(WfpInspectorTest, EnumerateWfpCalloutsHandlesPrivilegeCleanly) {
  auto allResult = EnumerateWfpCallouts(WfpCalloutQueryMode::All);
  if (allResult.has_value()) {
    // On privileged runs, Windows always has at least built-in WFP callouts registered.
    EXPECT_FALSE(allResult->empty());
  } else {
    // Unprivileged / sandboxed runs may receive ERROR_ACCESS_DENIED (5) from FwpmEngineOpen0.
    EXPECT_EQ(allResult.error().value(), ERROR_ACCESS_DENIED);
  }

  auto conflictResult = EnumerateWfpCallouts(WfpCalloutQueryMode::PotentialConflictsOnly);
  if (!conflictResult.has_value()) {
    EXPECT_EQ(conflictResult.error().value(), ERROR_ACCESS_DENIED);
  }
}

TEST(WfpInspectorTest, StopWindowsServiceRejectsEmptyName) {
  auto result = StopWindowsService(L"");
  EXPECT_FALSE(result.has_value());
  EXPECT_EQ(result.error(), std::make_error_code(std::errc::invalid_argument));
}

} // namespace
} // namespace gh
