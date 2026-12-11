#include <memory>
#include <string>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "DnsEndpointListener.hpp"
#include "DnsForwarder.hpp"
#include "DnsPacket.hpp"
#include "DnsRouter.hpp"
#include "DnsUpstream.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "UdpPacketCodec.hpp"

using namespace gh;
using namespace gh::dns;

namespace {

class TestDnsForwarderCallbacks : public Interface::DnsForwarderCallbacks {
public:
  struct Record {
    std::string Upstream;
    std::string Domain;
    std::variant<std::vector<Interface::Ip4Address>, std::vector<Interface::Ip6Address>> Results;
  };

  void OnDnsQueryResult(const std::string& upstream, const std::string& domain, DnsQueryResult results) override {
    Record rec{.Upstream = upstream, .Domain = domain};
    std::visit(
        [&rec](const auto& span) {
          using T = std::decay_t<decltype(span)>;
          if constexpr (std::is_same_v<T, std::span<const Interface::Ip4Address>>) {
            rec.Results = std::vector<Interface::Ip4Address>(span.begin(), span.end());
          } else {
            rec.Results = std::vector<Interface::Ip6Address>(span.begin(), span.end());
          }
        },
        results);
    Invocations.push_back(std::move(rec));
  }

  std::vector<Record> Invocations;
};

void WriteTestUint16(std::vector<uint8_t>& buf, uint16_t value) {
  buf.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
  buf.push_back(static_cast<uint8_t>(value & 0xFF));
}

void WriteTestUint32(std::vector<uint8_t>& buf, uint32_t value) {
  buf.push_back(static_cast<uint8_t>((value >> 24) & 0xFF));
  buf.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
  buf.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
  buf.push_back(static_cast<uint8_t>(value & 0xFF));
}

void EncodeTestDomainName(std::vector<uint8_t>& buf, const std::string& domain) {
  if (domain.empty() || domain == ".") {
    buf.push_back(0);
    return;
  }

  size_t start = 0;
  while (start < domain.size()) {
    size_t dot = domain.find('.', start);
    if (dot == std::string::npos) {
      dot = domain.size();
    }
    size_t len = dot - start;
    if (len > 0 && len <= 63) {
      buf.push_back(static_cast<uint8_t>(len));
      buf.insert(buf.end(), domain.begin() + static_cast<ptrdiff_t>(start),
                 domain.begin() + static_cast<ptrdiff_t>(dot));
    }
    start = dot + 1;
  }
  buf.push_back(0);
}

auto SerializeTestPacket(const DnsPacket& packet) -> std::vector<uint8_t> {
  std::vector<uint8_t> buf;
  buf.reserve(512);

  WriteTestUint16(buf, packet.Header.Id);
  WriteTestUint16(buf, packet.Header.Flags);
  WriteTestUint16(buf, static_cast<uint16_t>(packet.Questions.size()));
  WriteTestUint16(buf, static_cast<uint16_t>(packet.Answers.size()));
  WriteTestUint16(buf, static_cast<uint16_t>(packet.Authorities.size()));
  WriteTestUint16(buf, static_cast<uint16_t>(packet.Additionals.size()));

  for (const auto& q : packet.Questions) {
    EncodeTestDomainName(buf, q.QName);
    WriteTestUint16(buf, q.QType);
    WriteTestUint16(buf, q.QClass);
  }

  auto writeRRs = [&](const std::vector<DnsResourceRecord>& section) {
    for (const auto& rr : section) {
      EncodeTestDomainName(buf, rr.Name);
      WriteTestUint16(buf, rr.Type);
      WriteTestUint16(buf, rr.RClass);
      WriteTestUint32(buf, rr.Ttl);
      WriteTestUint16(buf, static_cast<uint16_t>(rr.RData.size()));
      buf.insert(buf.end(), rr.RData.begin(), rr.RData.end());
    }
  };

  writeRRs(packet.Answers);
  writeRRs(packet.Authorities);
  writeRRs(packet.Additionals);

  return buf;
}

} // namespace

TEST(DnsPacketTest, SerializeAndParseHeaderAndQuestion) {
  DnsPacket orig;
  orig.Header.Id = 0x1234;
  orig.Header.SetResponse(false);
  orig.Header.SetRCode(DnsRCode::NoError);

  DnsQuestion q;
  q.QName = "www.example.com";
  q.QType = static_cast<uint16_t>(DnsType::A);
  q.QClass = 1;
  orig.Questions.push_back(q);

  auto serialized = SerializeTestPacket(orig);
  EXPECT_FALSE(serialized.empty());

  auto parsedRes = DnsPacket::Parse(serialized);
  ASSERT_TRUE(parsedRes.has_value());

  EXPECT_EQ(parsedRes->Header.Id, 0x1234);
  EXPECT_TRUE(parsedRes->Header.IsQuery());
  EXPECT_EQ(parsedRes->Header.GetRCode(), DnsRCode::NoError);
  ASSERT_EQ(parsedRes->Questions.size(), 1u);
  EXPECT_EQ(parsedRes->Questions[0].QName, "www.example.com");
  EXPECT_EQ(parsedRes->Questions[0].QType, static_cast<uint16_t>(DnsType::A));
}

TEST(DnsPacketTest, SerializeAndParseAnswerRecord) {
  DnsPacket orig;
  orig.Header.Id = 0x5678;
  orig.Header.SetResponse(true);

  DnsResourceRecord rr;
  rr.Name = "api.google.com";
  rr.Type = static_cast<uint16_t>(DnsType::A);
  rr.RClass = 1;
  rr.Ttl = 600;
  rr.RData = {8, 8, 8, 8};
  orig.Answers.push_back(rr);

  auto serialized = SerializeTestPacket(orig);
  auto parsedRes = DnsPacket::Parse(serialized);
  ASSERT_TRUE(parsedRes.has_value());

  EXPECT_EQ(parsedRes->Header.Id, 0x5678);
  EXPECT_TRUE(parsedRes->Header.IsResponse());
  ASSERT_EQ(parsedRes->Answers.size(), 1u);
  EXPECT_EQ(parsedRes->Answers[0].Name, "api.google.com");
  EXPECT_EQ(parsedRes->Answers[0].Ttl, 600u);
  EXPECT_EQ(parsedRes->Answers[0].RData, (std::vector<uint8_t>{8, 8, 8, 8}));
}

TEST(DnsRouterTest, SuffixMatchingAndLongestMatchWins) {
  boost::asio::io_context io;

  auto defaultClient = std::make_shared<DnsUpstream>(
      io.get_executor(), "default", std::vector<boost::asio::ip::udp::endpoint>{}, Interface::PolicyRule::ByPassRoute{});
  auto companyClient = std::make_shared<DnsUpstream>(
      io.get_executor(), "company", std::vector<boost::asio::ip::udp::endpoint>{}, Interface::PolicyRule::ByPassRoute{});
  auto subCompanyClient = std::make_shared<DnsUpstream>(
      io.get_executor(), "subCompany", std::vector<boost::asio::ip::udp::endpoint>{},
      Interface::PolicyRule::ByPassRoute{});

  DnsRouter::Configuration config{
      .DefaultRoute = defaultClient,
      .Routes =
          {
              {"company.com", companyClient},
              {"internal.company.com", subCompanyClient},
          },
  };
  TestDnsForwarderCallbacks callbacks;
  auto router = std::make_shared<DnsRouter>(std::move(config), callbacks);

  // Exact & Suffix matching
  EXPECT_EQ(router->Route("foo.bar.org"), defaultClient);
  EXPECT_EQ(router->Route("company.com"), companyClient);
  EXPECT_EQ(router->Route("web.company.com"), companyClient);
  EXPECT_EQ(router->Route("internal.company.com"), subCompanyClient);
  EXPECT_EQ(router->Route("api.internal.company.com"), subCompanyClient);

  // Test weak_ptr expiration handling
  subCompanyClient.reset();
  EXPECT_EQ(router->Route("api.internal.company.com"), companyClient);

  companyClient.reset();
  EXPECT_EQ(router->Route("company.com"), defaultClient);

  defaultClient.reset();
  EXPECT_EQ(router->Route("foo.bar.org"), std::nullopt);
}

TEST(DnsUpstreamTest, EphemeralLocalPortBinding) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto client = std::make_shared<DnsUpstream>(
        io.get_executor(), "test_upstream",
        std::vector<boost::asio::ip::udp::endpoint>{
            boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 53053)},
        Interface::PolicyRule::ByPassRoute{});

    auto errStart = co_await client->Start();
    EXPECT_FALSE(errStart);

    uint16_t port = client->GetLocalPort();
    EXPECT_GT(port, 0u);

    co_await client->Stop();
    testPassed = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(testPassed);
}

namespace {

auto ToDnsEndpoint(const boost::asio::ip::udp::endpoint& ep) -> Interface::DnsEndpoint {
  if (ep.address().is_v4()) {
    return Interface::DnsEndpoint{
        .Address = Interface::Ip4Address{.Bytes = ep.address().to_v4().to_bytes()},
        .Port = ep.port(),
    };
  }
  return Interface::DnsEndpoint{
      .Address = Interface::Ip6Address{.Bytes = ep.address().to_v6().to_bytes()},
      .Port = ep.port(),
  };
}

} // namespace

TEST(DnsForwarderIntegrationTest, EndToEndForwardingAndRouting) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    // 1. Setup mock upstream DNS server on ephemeral port
    boost::asio::ip::udp::endpoint mockUpstreamBindEp(boost::asio::ip::address_v4::loopback(), 0);
    auto mockSocket = std::make_shared<boost::asio::ip::udp::socket>(io.get_executor());
    mockSocket->open(mockUpstreamBindEp.protocol());
    mockSocket->bind(mockUpstreamBindEp);
    boost::asio::ip::udp::endpoint mockUpstreamEp = mockSocket->local_endpoint();

    // Spawn mock upstream echo coroutine
    auto mockUpstreamFiber =
        (co_await Omni::Fiber::GetCurrentOmniFiber())
            .Spawn("MockUpstream", [mockSocket]() -> Omni::Fiber::Coroutine<void> {
              std::vector<uint8_t> buf(2048);
              boost::asio::ip::udp::endpoint clientEp;

              auto [ec, n] = co_await mockSocket->async_receive_from(boost::asio::buffer(buf), clientEp,
                                                                     Omni::Fiber::AsioUseFiber);

              if (!ec) {
                auto req = DnsPacket::Parse(std::span<const uint8_t>(buf.data(), n));
                if (req) {
                  DnsPacket resp;
                  resp.Header.Id = req->Header.Id;
                  resp.Header.SetResponse(true);
                  resp.Questions = req->Questions;

                  DnsResourceRecord rr;
                  rr.Name = req->GetPrimaryQName();
                  rr.Type = static_cast<uint16_t>(DnsType::A);
                  rr.Ttl = 120;
                  rr.RData = {192, 168, 1, 100};
                  resp.Answers.push_back(rr);

                  auto wire = SerializeTestPacket(resp);
                  co_await mockSocket->async_send_to(boost::asio::buffer(wire), clientEp, Omni::Fiber::AsioUseFiber);
                }
              }
            });

    boost::asio::ip::udp::endpoint tempEp(boost::asio::ip::address_v4::loopback(), 0);
    boost::asio::ip::udp::socket tempSock(io.get_executor());
    tempSock.open(tempEp.protocol());
    tempSock.bind(tempEp);
    boost::asio::ip::udp::endpoint forwarderBindEp = tempSock.local_endpoint();
    tempSock.close();

    Interface::DnsForwarderConfiguration config{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(forwarderBindEp)}},
        .Upstreams = {{"mock", {.ServerEndpoints = {ToDnsEndpoint(mockUpstreamEp)}}}},
        .DefaultRoute = "mock",
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(io.get_executor(), std::move(config), callbacks,
                                                    std::weak_ptr<VpnSplitRule>{});
    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    boost::asio::ip::udp::endpoint forwarderListenEp = forwarderBindEp;

    // Send test query to DnsForwarder listener
    boost::asio::ip::udp::socket testClientSocket(io.get_executor());
    testClientSocket.open(boost::asio::ip::udp::v4());
    testClientSocket.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));

    DnsPacket queryPacket;
    queryPacket.Header.Id = 0xABCD;
    DnsQuestion q;
    q.QName = "test.company.com";
    q.QType = static_cast<uint16_t>(DnsType::A);
    queryPacket.Questions.push_back(q);

    auto queryWire = SerializeTestPacket(queryPacket);
    co_await testClientSocket.async_send_to(boost::asio::buffer(queryWire), forwarderListenEp,
                                            Omni::Fiber::AsioUseFiber);

    // Receive response from DnsForwarder
    std::vector<uint8_t> respBuf(2048);
    boost::asio::ip::udp::endpoint senderEp;
    auto [ecRecv, respLen] =
        co_await testClientSocket.async_receive_from(boost::asio::buffer(respBuf), senderEp, Omni::Fiber::AsioUseFiber);

    if (ecRecv) {
      BOOST_LOG_TRIVIAL(error) << "testClientSocket receive failed: " << ecRecv.message();
    }
    EXPECT_FALSE(ecRecv);
    auto respPacket = DnsPacket::Parse(std::span<const uint8_t>(respBuf.data(), respLen));
    EXPECT_TRUE(respPacket.has_value());
    if (respPacket) {
      EXPECT_EQ(respPacket->Header.Id, 0xABCD);
      EXPECT_TRUE(respPacket->Header.IsResponse());
      EXPECT_EQ(respPacket->Answers.size(), 1u);
      if (!respPacket->Answers.empty()) {
        EXPECT_EQ(respPacket->Answers[0].Name, "test.company.com");
        EXPECT_EQ(respPacket->Answers[0].RData, (std::vector<uint8_t>{192, 168, 1, 100}));
      }
    }

    // Cleanup
    mockSocket->close();
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(mockUpstreamFiber);
    testClientSocket.close();
    co_await forwarder->Stop();

    testPassed = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderTest, ConstructWithMultipleUpstreamsAndDomainRouting) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    // 1. Mock Default Upstream Server (returns 1.1.1.1)
    boost::asio::ip::udp::socket defaultMockSock(io.get_executor());
    defaultMockSock.open(boost::asio::ip::udp::v4());
    defaultMockSock.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    boost::asio::ip::udp::endpoint defaultMockEp = defaultMockSock.local_endpoint();

    auto defaultFiber = (co_await Omni::Fiber::GetCurrentOmniFiber())
                            .Spawn("DefaultMock", [&defaultMockSock]() -> Omni::Fiber::Coroutine<void> {
                              std::vector<uint8_t> buf(2048);
                              boost::asio::ip::udp::endpoint clientEp;
                              auto [ec, n] = co_await defaultMockSock.async_receive_from(
                                  boost::asio::buffer(buf), clientEp, Omni::Fiber::AsioUseFiber);
                              if (!ec) {
                                auto req = DnsPacket::Parse(std::span<const uint8_t>(buf.data(), n));
                                if (req) {
                                  DnsPacket resp;
                                  resp.Header.Id = req->Header.Id;
                                  resp.Header.SetResponse(true);
                                  resp.Questions = req->Questions;
                                  resp.Answers.push_back(DnsResourceRecord{
                                      .Name = req->GetPrimaryQName(),
                                      .Type = static_cast<uint16_t>(DnsType::A),
                                      .Ttl = 60,
                                      .RData = {1, 1, 1, 1},
                                  });
                                  auto wire = SerializeTestPacket(resp);
                                  co_await defaultMockSock.async_send_to(boost::asio::buffer(wire), clientEp,
                                                                         Omni::Fiber::AsioUseFiber);
                                }
                              }
                            });

    // 2. Mock Corp Upstream Server (returns 10.0.0.1)
    boost::asio::ip::udp::socket corpMockSock(io.get_executor());
    corpMockSock.open(boost::asio::ip::udp::v4());
    corpMockSock.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    boost::asio::ip::udp::endpoint corpMockEp = corpMockSock.local_endpoint();

    auto corpFiber =
        (co_await Omni::Fiber::GetCurrentOmniFiber())
            .Spawn("CorpMock", [&corpMockSock]() -> Omni::Fiber::Coroutine<void> {
              std::vector<uint8_t> buf(2048);
              boost::asio::ip::udp::endpoint clientEp;
              auto [ec, n] = co_await corpMockSock.async_receive_from(boost::asio::buffer(buf), clientEp,
                                                                      Omni::Fiber::AsioUseFiber);
              if (!ec) {
                auto req = DnsPacket::Parse(std::span<const uint8_t>(buf.data(), n));
                if (req) {
                  DnsPacket resp;
                  resp.Header.Id = req->Header.Id;
                  resp.Header.SetResponse(true);
                  resp.Questions = req->Questions;
                  resp.Answers.push_back(DnsResourceRecord{
                      .Name = req->GetPrimaryQName(),
                      .Type = static_cast<uint16_t>(DnsType::A),
                      .Ttl = 60,
                      .RData = {10, 0, 0, 1},
                  });
                  auto wire = SerializeTestPacket(resp);
                  co_await corpMockSock.async_send_to(boost::asio::buffer(wire), clientEp, Omni::Fiber::AsioUseFiber);
                }
              }
            });

    // 3. Configure DnsForwarder with routes
    boost::asio::ip::udp::endpoint listenEp(boost::asio::ip::address_v4::loopback(), 0);
    boost::asio::ip::udp::socket tempSock(io.get_executor());
    tempSock.open(listenEp.protocol());
    tempSock.bind(listenEp);
    boost::asio::ip::udp::endpoint forwarderBindEp = tempSock.local_endpoint();
    tempSock.close();

    Interface::DnsForwarderConfiguration config{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(forwarderBindEp)}},
        .Upstreams =
            {
                {"default_upstream", {.ServerEndpoints = {ToDnsEndpoint(defaultMockEp)}}},
                {"corp_upstream", {.ServerEndpoints = {ToDnsEndpoint(corpMockEp)}}},
            },
        .DefaultRoute = "default_upstream",
        .Routes = {{"internal.company.com", "corp_upstream"}},
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(io.get_executor(), std::move(config), callbacks,
                                                    std::weak_ptr<VpnSplitRule>{});
    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    boost::asio::ip::udp::socket clientSocket(io.get_executor());
    clientSocket.open(boost::asio::ip::udp::v4());
    clientSocket.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));

    // Send query for "internal.company.com" -> expect 10.0.0.1 from corp_upstream
    {
      DnsPacket queryPacket;
      queryPacket.Header.Id = 0x1111;
      queryPacket.Questions.push_back(
          DnsQuestion{.QName = "api.internal.company.com", .QType = static_cast<uint16_t>(DnsType::A)});
      auto wire = SerializeTestPacket(queryPacket);
      co_await clientSocket.async_send_to(boost::asio::buffer(wire), forwarderBindEp, Omni::Fiber::AsioUseFiber);

      std::vector<uint8_t> respBuf(2048);
      boost::asio::ip::udp::endpoint senderEp;
      auto [ec, n] =
          co_await clientSocket.async_receive_from(boost::asio::buffer(respBuf), senderEp, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(ec);
      auto resp = DnsPacket::Parse(std::span<const uint8_t>(respBuf.data(), n));
      EXPECT_TRUE(resp.has_value());
      if (resp.has_value()) {
        EXPECT_EQ(resp->Answers.size(), 1u);
        if (!resp->Answers.empty()) {
          EXPECT_EQ(resp->Answers[0].RData, (std::vector<uint8_t>{10, 0, 0, 1}));
        }
      }
    }

    // Cleanup
    defaultMockSock.close();
    corpMockSock.close();
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(defaultFiber);
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(corpFiber);
    clientSocket.close();
    co_await forwarder->Stop();

    testPassed = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderTest, ExposeConfigurationOfForwarderAndComponents) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::udp::endpoint ep1(boost::asio::ip::address_v4::loopback(), 53051);
    boost::asio::ip::udp::endpoint ep2(boost::asio::ip::address_v4::loopback(), 53052);
    boost::asio::ip::udp::endpoint srv1(boost::asio::ip::make_address_v4("8.8.8.8"), 53);
    boost::asio::ip::udp::endpoint srv2(boost::asio::ip::make_address_v4("8.8.4.4"), 53);
    boost::asio::ip::udp::endpoint srv3(boost::asio::ip::make_address_v4("10.0.0.1"), 53);

    Interface::DnsForwarderConfiguration initConfig{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(ep1)},
                      Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(ep2)}},
        .Upstreams =
            {
                {"u1", {.ServerEndpoints = {ToDnsEndpoint(srv1), ToDnsEndpoint(srv2)}}},
                {"u2", {.ServerEndpoints = {ToDnsEndpoint(srv3)}}},
            },
        .DefaultRoute = "u1",
        .Routes = {{"company.com", "u2"}, {"internal.company.com", "u2"}},
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(io.get_executor(), std::move(initConfig), callbacks,
                                                    std::weak_ptr<VpnSplitRule>{});

    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    // Query configuration after starting
    auto config = forwarder->GetConfiguration();

    // Check listeners
    EXPECT_EQ(config.Listeners.size(), 2u);
    bool foundEp1 = false;
    bool foundEp2 = false;
    for (const auto& l : config.Listeners) {
      const auto* udpListener = std::get_if<Interface::DnsListenerConfiguration>(&l);
      EXPECT_NE(udpListener, nullptr);
      if (udpListener == nullptr) {
        continue;
      }
      if (udpListener->LocalEndpoint.Port == 53051) {
        foundEp1 = true;
        EXPECT_EQ(std::get<Interface::Ip4Address>(udpListener->LocalEndpoint.Address).Bytes,
                  (std::array<uint8_t, 4>{127, 0, 0, 1}));
      } else if (udpListener->LocalEndpoint.Port == 53052) {
        foundEp2 = true;
        EXPECT_EQ(std::get<Interface::Ip4Address>(udpListener->LocalEndpoint.Address).Bytes,
                  (std::array<uint8_t, 4>{127, 0, 0, 1}));
      }
    }
    EXPECT_TRUE(foundEp1);
    EXPECT_TRUE(foundEp2);

    // Check upstreams and server endpoints
    EXPECT_EQ(config.Upstreams.size(), 2u);
    auto itU1 = config.Upstreams.find("u1");
    EXPECT_NE(itU1, config.Upstreams.end());
    if (itU1 != config.Upstreams.end()) {
      EXPECT_GT(itU1->second.LocalPort, 0u);
      EXPECT_EQ(itU1->second.ServerEndpoints.size(), 2u);
      if (itU1->second.ServerEndpoints.size() == 2u) {
        EXPECT_EQ(itU1->second.ServerEndpoints[0].Port, 53u);
        EXPECT_EQ(std::get<Interface::Ip4Address>(itU1->second.ServerEndpoints[0].Address).Bytes,
                  (std::array<uint8_t, 4>{8, 8, 8, 8}));
        EXPECT_EQ(itU1->second.ServerEndpoints[1].Port, 53u);
        EXPECT_EQ(std::get<Interface::Ip4Address>(itU1->second.ServerEndpoints[1].Address).Bytes,
                  (std::array<uint8_t, 4>{8, 8, 4, 4}));
      }
    }

    auto itU2 = config.Upstreams.find("u2");
    EXPECT_NE(itU2, config.Upstreams.end());
    if (itU2 != config.Upstreams.end()) {
      EXPECT_GT(itU2->second.LocalPort, 0u);
      EXPECT_EQ(itU2->second.ServerEndpoints.size(), 1u);
      if (itU2->second.ServerEndpoints.size() == 1u) {
        EXPECT_EQ(itU2->second.ServerEndpoints[0].Port, 53u);
        EXPECT_EQ(std::get<Interface::Ip4Address>(itU2->second.ServerEndpoints[0].Address).Bytes,
                  (std::array<uint8_t, 4>{10, 0, 0, 1}));
      }
    }

    // Check default route
    EXPECT_TRUE(config.DefaultRoute.has_value());
    if (config.DefaultRoute.has_value()) {
      EXPECT_EQ(*config.DefaultRoute, "u1");
    }

    // Check routes
    EXPECT_EQ(config.Routes.size(), 2u);
    EXPECT_EQ(config.Routes.at("company.com"), "u2");
    EXPECT_EQ(config.Routes.at("internal.company.com"), "u2");

    co_await forwarder->Stop();
    testPassed = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderIntegrationTest, HandleMultipleSequentialQueries) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::udp::endpoint mockUpstreamBindEp(boost::asio::ip::address_v4::loopback(), 0);
    auto mockSocket = std::make_shared<boost::asio::ip::udp::socket>(io.get_executor());
    mockSocket->open(mockUpstreamBindEp.protocol());
    mockSocket->bind(mockUpstreamBindEp);
    boost::asio::ip::udp::endpoint mockUpstreamEp = mockSocket->local_endpoint();

    Cancel stopMock;
    auto mockUpstreamFiber =
        (co_await Omni::Fiber::GetCurrentOmniFiber())
            .Spawn("MockUpstream", [mockSocket, &stopMock]() -> Omni::Fiber::Coroutine<void> {
              while (!stopMock.IsTriggered()) {
                std::vector<uint8_t> buf(2048);
                boost::asio::ip::udp::endpoint clientEp;

                auto [ec, n] =
                    co_await mockSocket->async_receive_from(boost::asio::buffer(buf), clientEp, stopMock.AsioSlot()());
                if (ec) {
                  break;
                }

                auto req = DnsPacket::Parse(std::span<const uint8_t>(buf.data(), n));
                if (req) {
                  DnsPacket resp;
                  resp.Header.Id = req->Header.Id;
                  resp.Header.SetResponse(true);
                  resp.Questions = req->Questions;

                  DnsResourceRecord rr;
                  rr.Name = req->GetPrimaryQName();
                  rr.Type = static_cast<uint16_t>(DnsType::A);
                  rr.Ttl = 60;
                  rr.RData = {192, 168, 1, 100};
                  resp.Answers.push_back(rr);

                  auto wire = SerializeTestPacket(resp);
                  co_await mockSocket->async_send_to(boost::asio::buffer(wire), clientEp, Omni::Fiber::AsioUseFiber);
                }
              }
            });

    boost::asio::ip::udp::endpoint tempEp(boost::asio::ip::address_v4::loopback(), 0);
    boost::asio::ip::udp::socket tempSock(io.get_executor());
    tempSock.open(tempEp.protocol());
    tempSock.bind(tempEp);
    boost::asio::ip::udp::endpoint forwarderBindEp = tempSock.local_endpoint();
    tempSock.close();

    Interface::DnsForwarderConfiguration config{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(forwarderBindEp)}},
        .Upstreams = {{"mock", {.ServerEndpoints = {ToDnsEndpoint(mockUpstreamEp)}}}},
        .DefaultRoute = "mock",
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(io.get_executor(), std::move(config), callbacks,
                                                    std::weak_ptr<VpnSplitRule>{});
    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    boost::asio::ip::udp::socket testClientSocket(io.get_executor());
    testClientSocket.open(boost::asio::ip::udp::v4());
    testClientSocket.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));

    // Send and verify multiple sequential queries
    for (uint16_t i = 1; i <= 5; ++i) {
      DnsPacket queryPacket;
      queryPacket.Header.Id = 0x1000 + i;
      DnsQuestion q;
      q.QName = "query" + std::to_string(i) + ".example.com";
      q.QType = static_cast<uint16_t>(DnsType::A);
      queryPacket.Questions.push_back(q);

      auto queryWire = SerializeTestPacket(queryPacket);
      co_await testClientSocket.async_send_to(boost::asio::buffer(queryWire), forwarderBindEp,
                                              Omni::Fiber::AsioUseFiber);

      std::vector<uint8_t> respBuf(2048);
      boost::asio::ip::udp::endpoint senderEp;
      auto [ecRecv, respLen] = co_await testClientSocket.async_receive_from(boost::asio::buffer(respBuf), senderEp,
                                                                            Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(ecRecv);
      auto respPacket = DnsPacket::Parse(std::span<const uint8_t>(respBuf.data(), respLen));
      EXPECT_TRUE(respPacket.has_value());
      if (respPacket.has_value()) {
        EXPECT_EQ(respPacket->Header.Id, 0x1000 + i);
        EXPECT_TRUE(respPacket->Header.IsResponse());
        EXPECT_EQ(respPacket->Answers.size(), 1u);
        if (!respPacket->Answers.empty()) {
          EXPECT_EQ(respPacket->Answers[0].Name, "query" + std::to_string(i) + ".example.com");
          EXPECT_EQ(respPacket->Answers[0].RData, (std::vector<uint8_t>{192, 168, 1, 100}));
        }
      }
    }

    // Cleanup
    stopMock.Trigger();
    mockSocket->close();
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(mockUpstreamFiber);
    testClientSocket.close();
    co_await forwarder->Stop();

    testPassed = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderCallbacksTest, NotifyAAndAaaaQueriesWithResults) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::udp::endpoint mockBindEp(boost::asio::ip::address_v4::loopback(), 0);
    auto mockSocket = std::make_shared<boost::asio::ip::udp::socket>(ioContext.get_executor());
    mockSocket->open(mockBindEp.protocol());
    mockSocket->bind(mockBindEp);
    boost::asio::ip::udp::endpoint mockEp = mockSocket->local_endpoint();

    Cancel stopMock;
    auto mockFiber =
        (co_await Omni::Fiber::GetCurrentOmniFiber())
            .Spawn("MockUpstream", [mockSocket, &stopMock]() -> Omni::Fiber::Coroutine<void> {
              while (!stopMock.IsTriggered()) {
                std::vector<uint8_t> buf(2048);
                boost::asio::ip::udp::endpoint clientEp;
                auto [ec, n] =
                    co_await mockSocket->async_receive_from(boost::asio::buffer(buf), clientEp, stopMock.AsioSlot()());
                if (ec) {
                  break;
                }

                auto req = DnsPacket::Parse(std::span<const uint8_t>(buf.data(), n));
                if (!req || req->Questions.empty()) {
                  continue;
                }

                DnsPacket resp;
                resp.Header.Id = req->Header.Id;
                resp.Header.SetResponse(true);
                resp.Questions = req->Questions;

                const auto& question = req->Questions[0];
                if (question.QType == static_cast<uint16_t>(DnsType::A)) {
                  resp.Answers.push_back(DnsResourceRecord{
                      .Name = question.QName,
                      .Type = static_cast<uint16_t>(DnsType::A),
                      .Ttl = 60,
                      .RData = {192, 168, 1, 100},
                  });
                } else if (question.QType == static_cast<uint16_t>(DnsType::AAAA)) {
                  resp.Answers.push_back(DnsResourceRecord{
                      .Name = question.QName,
                      .Type = static_cast<uint16_t>(DnsType::AAAA),
                      .Ttl = 60,
                      .RData = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
                  });
                }

                auto wire = SerializeTestPacket(resp);
                co_await mockSocket->async_send_to(boost::asio::buffer(wire), clientEp, Omni::Fiber::AsioUseFiber);
              }
            });

    boost::asio::ip::udp::endpoint listenEp(boost::asio::ip::address_v4::loopback(), 0);
    boost::asio::ip::udp::socket tempSock(ioContext.get_executor());
    tempSock.open(listenEp.protocol());
    tempSock.bind(listenEp);
    boost::asio::ip::udp::endpoint forwarderBindEp = tempSock.local_endpoint();
    tempSock.close();

    Interface::DnsForwarderConfiguration config{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(forwarderBindEp)}},
        .Upstreams = {{"test_upstream", {.ServerEndpoints = {ToDnsEndpoint(mockEp)}}}},
        .DefaultRoute = "test_upstream",
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(ioContext.get_executor(), std::move(config), callbacks,
                                                    std::weak_ptr<VpnSplitRule>{});
    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    boost::asio::ip::udp::socket clientSock(ioContext.get_executor());
    clientSock.open(boost::asio::ip::udp::v4());
    clientSock.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));

    // 1. Send A query
    {
      DnsPacket query;
      query.Header.Id = 0x1001;
      query.Questions.push_back(DnsQuestion{.QName = "ipv4.example.com", .QType = static_cast<uint16_t>(DnsType::A)});
      auto wire = SerializeTestPacket(query);
      co_await clientSock.async_send_to(boost::asio::buffer(wire), forwarderBindEp, Omni::Fiber::AsioUseFiber);

      std::vector<uint8_t> respBuf(2048);
      boost::asio::ip::udp::endpoint senderEp;
      auto [ec, n] =
          co_await clientSock.async_receive_from(boost::asio::buffer(respBuf), senderEp, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(ec);
    }

    // 2. Send AAAA query
    {
      DnsPacket query;
      query.Header.Id = 0x1002;
      query.Questions.push_back(
          DnsQuestion{.QName = "ipv6.example.com", .QType = static_cast<uint16_t>(DnsType::AAAA)});
      auto wire = SerializeTestPacket(query);
      co_await clientSock.async_send_to(boost::asio::buffer(wire), forwarderBindEp, Omni::Fiber::AsioUseFiber);

      std::vector<uint8_t> respBuf(2048);
      boost::asio::ip::udp::endpoint senderEp;
      auto [ec, n] =
          co_await clientSock.async_receive_from(boost::asio::buffer(respBuf), senderEp, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(ec);
    }

    // Verify callbacks
    EXPECT_EQ(callbacks.Invocations.size(), 2u);
    if (callbacks.Invocations.size() >= 2u) {
      EXPECT_EQ(callbacks.Invocations[0].Upstream, "test_upstream");
      EXPECT_EQ(callbacks.Invocations[0].Domain, "ipv4.example.com");
      EXPECT_TRUE(std::holds_alternative<std::vector<Interface::Ip4Address>>(callbacks.Invocations[0].Results));
      const auto& ips4 = std::get<std::vector<Interface::Ip4Address>>(callbacks.Invocations[0].Results);
      EXPECT_EQ(ips4.size(), 1u);
      if (!ips4.empty()) {
        EXPECT_EQ(ips4[0].Bytes, (std::array<uint8_t, 4>{192, 168, 1, 100}));
      }

      EXPECT_EQ(callbacks.Invocations[1].Upstream, "test_upstream");
      EXPECT_EQ(callbacks.Invocations[1].Domain, "ipv6.example.com");
      EXPECT_TRUE(std::holds_alternative<std::vector<Interface::Ip6Address>>(callbacks.Invocations[1].Results));
      const auto& ips6 = std::get<std::vector<Interface::Ip6Address>>(callbacks.Invocations[1].Results);
      EXPECT_EQ(ips6.size(), 1u);
      if (!ips6.empty()) {
        EXPECT_EQ(ips6[0].Bytes, (std::array<uint8_t, 16>{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
      }
    }

    stopMock.Trigger();
    mockSocket->close();
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(mockFiber);
    clientSock.close();
    co_await forwarder->Stop();

    testPassed = true;
    co_return;
  });

  ioContext.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderCallbacksTest, NotifyUnroutedQueryWithEmptyResults) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::udp::endpoint listenEp(boost::asio::ip::address_v4::loopback(), 0);
    boost::asio::ip::udp::socket tempSock(ioContext.get_executor());
    tempSock.open(listenEp.protocol());
    tempSock.bind(listenEp);
    boost::asio::ip::udp::endpoint forwarderBindEp = tempSock.local_endpoint();
    tempSock.close();

    Interface::DnsForwarderConfiguration config{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(forwarderBindEp)}},
        .Upstreams = {},
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(ioContext.get_executor(), std::move(config), callbacks,
                                                    std::weak_ptr<VpnSplitRule>{});
    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    boost::asio::ip::udp::socket clientSock(ioContext.get_executor());
    clientSock.open(boost::asio::ip::udp::v4());
    clientSock.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));

    // Send query for unrouted domain
    DnsPacket query;
    query.Header.Id = 0x2001;
    query.Questions.push_back(DnsQuestion{.QName = "unknown.domain.org", .QType = static_cast<uint16_t>(DnsType::A)});
    auto wire = SerializeTestPacket(query);
    co_await clientSock.async_send_to(boost::asio::buffer(wire), forwarderBindEp, Omni::Fiber::AsioUseFiber);

    std::vector<uint8_t> respBuf(2048);
    boost::asio::ip::udp::endpoint senderEp;
    auto [ec, n] =
        co_await clientSock.async_receive_from(boost::asio::buffer(respBuf), senderEp, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(ec);

    // Verify callback was invoked with empty upstream and empty results
    EXPECT_EQ(callbacks.Invocations.size(), 1u);
    if (!callbacks.Invocations.empty()) {
      EXPECT_EQ(callbacks.Invocations[0].Upstream, "");
      EXPECT_EQ(callbacks.Invocations[0].Domain, "unknown.domain.org");
      EXPECT_TRUE(std::holds_alternative<std::vector<Interface::Ip4Address>>(callbacks.Invocations[0].Results));
      EXPECT_TRUE(std::get<std::vector<Interface::Ip4Address>>(callbacks.Invocations[0].Results).empty());
    }

    clientSock.close();
    co_await forwarder->Stop();

    testPassed = true;
    co_return;
  });

  ioContext.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderCallbacksTest, NonAOrAaaaQueryDoesNotTriggerCallback) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::udp::endpoint listenEp(boost::asio::ip::address_v4::loopback(), 0);
    boost::asio::ip::udp::socket tempSock(ioContext.get_executor());
    tempSock.open(listenEp.protocol());
    tempSock.bind(listenEp);
    boost::asio::ip::udp::endpoint forwarderBindEp = tempSock.local_endpoint();
    tempSock.close();

    Interface::DnsForwarderConfiguration config{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(forwarderBindEp)}},
        .Upstreams = {},
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(ioContext.get_executor(), std::move(config), callbacks,
                                                    std::weak_ptr<VpnSplitRule>{});
    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    boost::asio::ip::udp::socket clientSock(ioContext.get_executor());
    clientSock.open(boost::asio::ip::udp::v4());
    clientSock.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));

    // Send TXT query
    DnsPacket query;
    query.Header.Id = 0x3001;
    query.Questions.push_back(DnsQuestion{.QName = "txt.domain.org", .QType = static_cast<uint16_t>(DnsType::TXT)});
    auto wire = SerializeTestPacket(query);
    co_await clientSock.async_send_to(boost::asio::buffer(wire), forwarderBindEp, Omni::Fiber::AsioUseFiber);

    std::vector<uint8_t> respBuf(2048);
    boost::asio::ip::udp::endpoint senderEp;
    auto [ec, n] =
        co_await clientSock.async_receive_from(boost::asio::buffer(respBuf), senderEp, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(ec);

    // TXT queries must NOT trigger OnDnsQueryResult
    EXPECT_TRUE(callbacks.Invocations.empty());

    clientSock.close();
    co_await forwarder->Stop();

    testPassed = true;
    co_return;
  });

  ioContext.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderTest, BindsAndUnbindsVpnSplitRuleCallbacksOnStartAndStop) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::udp::endpoint listenEp(boost::asio::ip::address_v4::loopback(), 0);
    boost::asio::ip::udp::socket tempSock(ioContext.get_executor());
    tempSock.open(listenEp.protocol());
    tempSock.bind(listenEp);
    boost::asio::ip::udp::endpoint forwarderBindEp = tempSock.local_endpoint();
    tempSock.close();

    boost::asio::ip::udp::endpoint srv1(boost::asio::ip::make_address_v4("8.8.8.8"), 53);
    boost::asio::ip::udp::endpoint srv2(boost::asio::ip::make_address_v4("10.0.0.1"), 53);

    Interface::DnsForwarderConfiguration initConfig{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(forwarderBindEp)}},
        .Upstreams =
            {
                {"bypass_dns",
                 {.ServerEndpoints = {ToDnsEndpoint(srv1)}, .Action = Interface::PolicyRule::ByPassRoute{}}},
                {"discard_dns",
                 {.ServerEndpoints = {ToDnsEndpoint(srv2)}, .Action = Interface::PolicyRule::DiscardRoute{}}},
            },
        .DefaultRoute = "bypass_dns",
    };

    auto splitRule = std::make_shared<VpnSplitRule>();
    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(ioContext.get_executor(), std::move(initConfig), callbacks, splitRule);

    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    auto config = forwarder->GetConfiguration();
    auto itBypass = config.Upstreams.find("bypass_dns");
    auto itDiscard = config.Upstreams.find("discard_dns");
    EXPECT_NE(itBypass, config.Upstreams.end());
    EXPECT_NE(itDiscard, config.Upstreams.end());
    if (itBypass == config.Upstreams.end() || itDiscard == config.Upstreams.end()) {
      co_return;
    }

    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::ByPassRoute>(itBypass->second.Action));
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DiscardRoute>(itDiscard->second.Action));

    uint16_t bypassPort = itBypass->second.LocalPort;
    uint16_t discardPort = itDiscard->second.LocalPort;
    EXPECT_GT(bypassPort, 0u);
    EXPECT_GT(discardPort, 0u);

    // Resolve via VpnSplitRule while DnsForwarder is running
    auto localIp = boost::asio::ip::make_address_v4("127.0.0.1");
    auto remoteIp = boost::asio::ip::make_address_v4("8.8.8.8");
    ConnectionTracker::ConnectionKey bypassKey = ConnectionTracker::Ip4UdpKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = bypassPort, .RemotePort = 53};
    ConnectionTracker::ConnectionKey discardKey = ConnectionTracker::Ip4UdpKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = discardPort, .RemotePort = 53};
    ConnectionTracker::ConnectionKey tcpKey = ConnectionTracker::Ip4TcpKey{
        .LocalAddress = localIp, .RemoteAddress = remoteIp, .LocalPort = discardPort, .RemotePort = 53};

    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::ByPassRoute>(splitRule->Resolve(bypassKey)));
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DiscardRoute>(splitRule->Resolve(discardKey)));
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::ByPassRoute>(splitRule->Resolve(tcpKey)));

    co_await forwarder->Stop();

    // After Stop(), callback is removed and discardKey falls back to ByPassRoute
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::ByPassRoute>(splitRule->Resolve(discardKey)));

    testPassed = true;
    co_return;
  });

  ioContext.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderIntegrationTest, PreservesRawWireBytesAndCompressionPointers) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::udp::socket mockSocket(ioContext.get_executor());
    mockSocket.open(boost::asio::ip::udp::v4());
    mockSocket.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    boost::asio::ip::udp::endpoint mockEp = mockSocket.local_endpoint();

    // Compressed DNS response mirroring a CNAME chain where Answer 2's CNAME RDATA
    // contains a compression pointer (0xc0 0x3d) into Answer 1's CNAME RDATA.
    // Offset 0x00..0x0b: Header (TxID patched dynamically, flags=0x8180, QD=1, AN=3)
    // Offset 0x0c..0x1c: 04 zz12 06 yirujs 03 com 00 (offset 0x18 = 03 com 00)
    // Offset 0x1d..0x20: QTYPE=A, QCLASS=IN
    // Offset 0x21..0x4e: Answer 1: NAME=c0 0c, CNAME -> 04 zz12 06 yirujs 03 com [0x3d:] 03 cdn 0b chinamobile c0 18
    // Offset 0x4f..0x6c: Answer 2: NAME=c0 2d, CNAME -> 09 81695619v 02 v6 01 d c0 3d
    // Offset 0x6d..0x7c: Answer 3: NAME=c0 5b, A -> 39.136.91.117 (0x27 0x88 0x5b 0x75)
    const std::vector<uint8_t> compressedResponseTemplate = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x04, 'z',  'z',  '1',  '2',  0x06, 'y',  'i',  'r',  'u',  'j',  's',  0x03, 'c',  'o',  'm',  0x00,
        0x00, 0x01, 0x00, 0x01,
        // Answer 1 (offset 0x21): NAME = c0 0c, TYPE = CNAME (5), CLASS = IN (1), TTL = 142, RDLEN = 34
        0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x8e, 0x00, 0x22,
        // RDATA starts at offset 0x2d; "03 cdn..." starts at offset 0x3d
        0x04, 'z',  'z',  '1',  '2',  0x06, 'y',  'i',  'r',  'u',  'j',  's',  0x03, 'c',  'o',  'm',
        0x03, 'c',  'd',  'n',  0x0b, 'c',  'h',  'i',  'n',  'a',  'm',  'o',  'b',  'i',  'l',  'e',  0xc0, 0x18,
        // Answer 2 (offset 0x4f): NAME = c0 2d, TYPE = CNAME (5), CLASS = IN (1), TTL = 14, RDLEN = 17
        0xc0, 0x2d, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x11,
        // RDATA starts at offset 0x5b, ends with pointer c0 3d -> cdn.chinamobile.com
        0x09, '8',  '1',  '6',  '9',  '5',  '6',  '1',  '9',  'v',  0x02, 'v',  '6',  0x01, 'd',  0xc0, 0x3d,
        // Answer 3 (offset 0x6c): NAME = c0 5b, TYPE = A (1), CLASS = IN (1), TTL = 29, RDLEN = 4
        0xc0, 0x5b, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1d, 0x00, 0x04, 0x27, 0x88, 0x5b, 0x75,
    };

    std::vector<uint8_t> upstreamReceivedQuery;
    auto mockFiber =
        (co_await Omni::Fiber::GetCurrentOmniFiber())
            .Spawn("MockUpstream", [&mockSocket, &compressedResponseTemplate, &upstreamReceivedQuery]()
                       -> Omni::Fiber::Coroutine<void> {
              std::vector<uint8_t> buf(2048);
              boost::asio::ip::udp::endpoint clientEp;
              auto [ec, n] = co_await mockSocket.async_receive_from(boost::asio::buffer(buf), clientEp,
                                                                    Omni::Fiber::AsioUseFiber);
              if (!ec && n >= 2) {
                upstreamReceivedQuery.assign(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(n));
                std::vector<uint8_t> resp = compressedResponseTemplate;
                resp[0] = buf[0];
                resp[1] = buf[1];
                co_await mockSocket.async_send_to(boost::asio::buffer(resp), clientEp, Omni::Fiber::AsioUseFiber);
              }
            });

    boost::asio::ip::udp::socket tempSock(ioContext.get_executor());
    tempSock.open(boost::asio::ip::udp::v4());
    tempSock.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    boost::asio::ip::udp::endpoint forwarderBindEp = tempSock.local_endpoint();
    tempSock.close();

    Interface::DnsForwarderConfiguration config{
        .Listeners = {Interface::DnsListenerConfiguration{.LocalEndpoint = ToDnsEndpoint(forwarderBindEp)}},
        .Upstreams = {{"mock", {.ServerEndpoints = {ToDnsEndpoint(mockEp)}}}},
        .DefaultRoute = "mock",
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder = std::make_shared<DnsForwarder>(ioContext.get_executor(), std::move(config), callbacks,
                                                    std::weak_ptr<VpnSplitRule>{});
    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    boost::asio::ip::udp::socket clientSock(ioContext.get_executor());
    clientSock.open(boost::asio::ip::udp::v4());
    clientSock.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));

    // Send query with an EDNS0 OPT record in the Additional section (ARCOUNT=1)
    const std::vector<uint8_t> clientQueryWire = {
        0xf4, 0x4e, 0x01, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x04, 'z',  'z',  '1',  '2',  0x06, 'y',  'i',  'r',  'u',  'j',  's',  0x03, 'c',  'o',  'm',  0x00,
        0x00, 0x01, 0x00, 0x01,
        // OPT RR (root name 0x00, TYPE=41, UDP payload=4096, ext RCODE/flags=0, RDLEN=0)
        0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    co_await clientSock.async_send_to(boost::asio::buffer(clientQueryWire), forwarderBindEp,
                                      Omni::Fiber::AsioUseFiber);

    std::vector<uint8_t> respBuf(2048);
    boost::asio::ip::udp::endpoint senderEp;
    auto [ecRecv, respLen] =
        co_await clientSock.async_receive_from(boost::asio::buffer(respBuf), senderEp, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(ecRecv);
    respBuf.resize(respLen);

    // 1. Upstream received the exact query bytes (except TxID bytes 0..1)
    EXPECT_EQ(upstreamReceivedQuery.size(), clientQueryWire.size());
    if (upstreamReceivedQuery.size() == clientQueryWire.size()) {
      EXPECT_TRUE(std::equal(clientQueryWire.begin() + 2, clientQueryWire.end(), upstreamReceivedQuery.begin() + 2));
    }

    // 2. Client received the exact upstream response bytes with original TxID 0xf44e restored
    std::vector<uint8_t> expectedResp = compressedResponseTemplate;
    expectedResp[0] = 0xf4;
    expectedResp[1] = 0x4e;
    EXPECT_EQ(respBuf, expectedResp);

    // 3. OnDnsQueryResult callback still extracted the resolved A record IP
    EXPECT_EQ(callbacks.Invocations.size(), 1u);
    if (!callbacks.Invocations.empty()) {
      EXPECT_EQ(callbacks.Invocations[0].Upstream, "mock");
      EXPECT_EQ(callbacks.Invocations[0].Domain, "zz12.yirujs.com");
      EXPECT_TRUE(std::holds_alternative<std::vector<Interface::Ip4Address>>(callbacks.Invocations[0].Results));
      if (std::holds_alternative<std::vector<Interface::Ip4Address>>(callbacks.Invocations[0].Results)) {
        const auto& ips = std::get<std::vector<Interface::Ip4Address>>(callbacks.Invocations[0].Results);
        EXPECT_EQ(ips.size(), 1u);
        if (!ips.empty()) {
          EXPECT_EQ(ips[0].Bytes, (std::array<uint8_t, 4>{0x27, 0x88, 0x5b, 0x75}));
        }
      }
    }

    mockSocket.close();
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(mockFiber);
    clientSock.close();
    co_await forwarder->Stop();

    testPassed = true;
    co_return;
  });

  ioContext.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderTest, DnsEndpointListenerRoundTripAndDohPolicy) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    // Mock upstream DNS server returning a fixed A response (1.2.3.4)
    boost::asio::ip::udp::socket mockSocket(ioContext.get_executor());
    boost::asio::ip::udp::endpoint mockEp(boost::asio::ip::address_v4::loopback(), 0);
    mockSocket.open(mockEp.protocol());
    mockSocket.bind(mockEp);
    mockEp = mockSocket.local_endpoint();

    auto mockFiber = (co_await Omni::Fiber::GetCurrentOmniFiber()).Spawn(
        "mock_upstream", [&mockSocket]() -> Omni::Fiber::Coroutine<void> {
          for (int i = 0; i < 2; ++i) {
            std::vector<uint8_t> rxBuf(2048);
            boost::asio::ip::udp::endpoint senderEp;
            auto [ec, len] = co_await mockSocket.async_receive_from(boost::asio::buffer(rxBuf), senderEp,
                                                                    Omni::Fiber::AsioUseFiber);
            if (ec || len < 12) {
              co_return;
            }
            // Minimal valid response for "example.com" A -> 1.2.3.4
            std::vector<uint8_t> resp = {
                rxBuf[0], rxBuf[1], // copy upstream TxID
                0x81,     0x80,     // QR=1, RD=1, RA=1, NoError
                0x00,     0x01,     // QDCOUNT=1
                0x00,     0x01,     // ANCOUNT=1
                0x00,     0x00,     // NSCOUNT=0
                0x00,     0x00,     // ARCOUNT=0
                // QNAME: example.com
                0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
                0x00, 0x01, // QTYPE=A
                0x00, 0x01, // QCLASS=IN
                // Answer: pointer to offset 12, A, IN, TTL=60, RDLEN=4, 1.2.3.4
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4,
            };
            co_await mockSocket.async_send_to(boost::asio::buffer(resp), senderEp, Omni::Fiber::AsioUseFiber);
          }
        });

    auto vpnSplitRule = std::make_shared<VpnSplitRule>();
    auto dnsCacheSplitRule = std::make_shared<VpnSplitRule>();

    Interface::DnsForwarderConfiguration initConfig{
        .Listeners =
            {
                Interface::DnsEndpointListenerConfiguration{
                    .DnsCacheSplitRule = dnsCacheSplitRule,
                    .DohAction = Interface::PolicyRule::DiscardRoute{},
                },
            },
        .Upstreams =
            {
                {"mock", {.ServerEndpoints = {ToDnsEndpoint(mockEp)}, .Action = Interface::PolicyRule::ByPassRoute{}}},
            },
        .DefaultRoute = "mock",
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder =
        std::make_shared<DnsForwarder>(ioContext.get_executor(), std::move(initConfig), callbacks, vpnSplitRule);

    auto errStart = co_await forwarder->Start();
    EXPECT_FALSE(errStart);

    // 1. Verify GetConfiguration preserves DnsEndpointListenerConfiguration (DnsCacheSplitRule & DohAction)
    auto activeConfig = forwarder->GetConfiguration();
    EXPECT_EQ(activeConfig.Listeners.size(), 1u);
    if (!activeConfig.Listeners.empty()) {
      const auto* epCfg = std::get_if<Interface::DnsEndpointListenerConfiguration>(&activeConfig.Listeners[0]);
      EXPECT_NE(epCfg, nullptr);
      if (epCfg != nullptr) {
        EXPECT_EQ(epCfg->DnsCacheSplitRule.lock(), dnsCacheSplitRule);
        EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DiscardRoute>(epCfg->DohAction));
      }
    }

    // 2. Verify dnsCacheSplitRule resolves UDP:53 -> DnsForwardRoute and DoH ports -> DohAction
    const auto localV4 = boost::asio::ip::make_address_v4("192.168.1.50");
    const auto remoteV4 = boost::asio::ip::make_address_v4("192.168.1.1");
    const auto localV6 = boost::asio::ip::make_address_v6("fe80::10");
    const auto remoteV6 = boost::asio::ip::make_address_v6("fe80::1");

    ConnectionTracker::ConnectionKey v4DnsKey = ConnectionTracker::Ip4UdpKey{
        .LocalAddress = localV4, .RemoteAddress = remoteV4, .LocalPort = 54000, .RemotePort = 53};
    ConnectionTracker::ConnectionKey v6DnsKey = ConnectionTracker::Ip6UdpKey{
        .LocalAddress = localV6, .RemoteAddress = remoteV6, .LocalPort = 54001, .RemotePort = 53};
    ConnectionTracker::ConnectionKey dohTcpKey = ConnectionTracker::Ip4TcpKey{
        .LocalAddress = localV4, .RemoteAddress = remoteV4, .LocalPort = 54002, .RemotePort = 443};
    ConnectionTracker::ConnectionKey dohUdpKey = ConnectionTracker::Ip6UdpKey{
        .LocalAddress = localV6, .RemoteAddress = remoteV6, .LocalPort = 54003, .RemotePort = 443};
    ConnectionTracker::ConnectionKey dotTcpKey = ConnectionTracker::Ip4TcpKey{
        .LocalAddress = localV4, .RemoteAddress = remoteV4, .LocalPort = 54004, .RemotePort = 853};
    ConnectionTracker::ConnectionKey otherKey = ConnectionTracker::Ip4UdpKey{
        .LocalAddress = localV4, .RemoteAddress = remoteV4, .LocalPort = 54005, .RemotePort = 123};

    auto v4Action = dnsCacheSplitRule->Resolve(v4DnsKey);
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DnsForwardRoute>(v4Action));
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DnsForwardRoute>(dnsCacheSplitRule->Resolve(v6DnsKey)));
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DiscardRoute>(dnsCacheSplitRule->Resolve(dohTcpKey)));
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DiscardRoute>(dnsCacheSplitRule->Resolve(dohUdpKey)));
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DiscardRoute>(dnsCacheSplitRule->Resolve(dotTcpKey)));
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::ByPassRoute>(dnsCacheSplitRule->Resolve(otherKey)));

    auto weakListener = std::get<Interface::PolicyRule::DnsForwardRoute>(v4Action).Listener;
    auto listener = weakListener.lock();
    EXPECT_NE(listener, nullptr);
    if (!listener) {
      co_return;
    }

    // Build a raw DNS query for example.com (TxID 0x1337)
    const std::vector<uint8_t> queryWire = {
        0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',  0x00,
        0x00, 0x01, 0x00, 0x01,
    };

    Cancel cancel;

    // 3. IPv4 UDP:53 round-trip through Endpoint::Write -> Endpoint::Read
    auto v4QueryPkt = BuildUdpReplyPacket(
        UdpPacketMeta{.SrcAddress = remoteV4, .DstAddress = localV4, .SrcPort = 53, .DstPort = 54000}, queryWire);
    EXPECT_TRUE(v4QueryPkt.has_value());
    auto errWriteV4 = co_await listener->Write(*v4QueryPkt, cancel);
    EXPECT_FALSE(errWriteV4);

    Packet v4ReplyPkt;
    auto errReadV4 = co_await listener->Read(v4ReplyPkt, cancel);
    EXPECT_FALSE(errReadV4);
    auto v4ReplyExtracted = ExtractUdpPayload(v4ReplyPkt.Data());
    EXPECT_TRUE(v4ReplyExtracted.has_value());
    if (v4ReplyExtracted.has_value()) {
      EXPECT_EQ(std::get<boost::asio::ip::address_v4>(v4ReplyExtracted->Meta.SrcAddress), remoteV4);
      EXPECT_EQ(std::get<boost::asio::ip::address_v4>(v4ReplyExtracted->Meta.DstAddress), localV4);
      EXPECT_EQ(v4ReplyExtracted->Meta.SrcPort, 53U);
      EXPECT_EQ(v4ReplyExtracted->Meta.DstPort, 54000U);
      auto parsedResp = DnsPacket::Parse(v4ReplyExtracted->Payload);
      EXPECT_TRUE(parsedResp.has_value());
      if (parsedResp.has_value()) {
        EXPECT_EQ(parsedResp->Header.Id, 0x1337U);
        EXPECT_EQ(parsedResp->Answers.size(), 1U);
      }
    }

    // 4. IPv6 UDP:53 round-trip through Endpoint::Write -> Endpoint::Read
    auto v6QueryPkt = BuildUdpReplyPacket(
        UdpPacketMeta{.SrcAddress = remoteV6, .DstAddress = localV6, .SrcPort = 53, .DstPort = 54001}, queryWire);
    EXPECT_TRUE(v6QueryPkt.has_value());
    auto errWriteV6 = co_await listener->Write(*v6QueryPkt, cancel);
    EXPECT_FALSE(errWriteV6);

    Packet v6ReplyPkt;
    auto errReadV6 = co_await listener->Read(v6ReplyPkt, cancel);
    EXPECT_FALSE(errReadV6);
    auto v6ReplyExtracted = ExtractUdpPayload(v6ReplyPkt.Data());
    EXPECT_TRUE(v6ReplyExtracted.has_value());
    if (v6ReplyExtracted.has_value()) {
      EXPECT_EQ(std::get<boost::asio::ip::address_v6>(v6ReplyExtracted->Meta.SrcAddress), remoteV6);
      EXPECT_EQ(std::get<boost::asio::ip::address_v6>(v6ReplyExtracted->Meta.DstAddress), localV6);
      EXPECT_EQ(v6ReplyExtracted->Meta.SrcPort, 53U);
      EXPECT_EQ(v6ReplyExtracted->Meta.DstPort, 54001U);
      auto parsedResp = DnsPacket::Parse(v6ReplyExtracted->Payload);
      EXPECT_TRUE(parsedResp.has_value());
      if (parsedResp.has_value()) {
        EXPECT_EQ(parsedResp->Header.Id, 0x1337U);
        EXPECT_EQ(parsedResp->Answers.size(), 1U);
      }
    }

    // 5. Stop DnsForwarder -> unregisters callback, expires weak_ptr, closes Read()
    listener.reset();
    co_await forwarder->Stop();
    EXPECT_TRUE(weakListener.expired());
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::ByPassRoute>(dnsCacheSplitRule->Resolve(v4DnsKey)));

    mockSocket.close();
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(mockFiber);

    testPassed = true;
    co_return;
  });

  ioContext.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderTest, DualStackUpstreamSupportsIpv6AndIpv4Servers) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::system::error_code v6CheckEc;
    boost::asio::ip::udp::socket mockV6Socket(ioContext.get_executor());
    mockV6Socket.open(boost::asio::ip::udp::v6(), v6CheckEc);
    if (!v6CheckEc) {
      mockV6Socket.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), v6CheckEc);
    }
    if (v6CheckEc) {
      // Host does not have IPv6 loopback enabled; skip IPv6 live socket portion cleanly.
      testPassed = true;
      co_return;
    }
    const auto mockV6Ep = mockV6Socket.local_endpoint();

    boost::asio::ip::udp::socket mockV4Socket(ioContext.get_executor());
    mockV4Socket.open(boost::asio::ip::udp::v4());
    mockV4Socket.bind(boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
    const auto mockV4Ep = mockV4Socket.local_endpoint();

    auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
    auto v6UpstreamFiber = currentFiber.Spawn("mock_v6_upstream", [&mockV6Socket]() -> Omni::Fiber::Coroutine<void> {
      std::vector<uint8_t> rxBuf(2048);
      boost::asio::ip::udp::endpoint senderEp;
      auto [ec, len] =
          co_await mockV6Socket.async_receive_from(boost::asio::buffer(rxBuf), senderEp, Omni::Fiber::AsioUseFiber);
      if (ec || len < 12) {
        co_return;
      }
      std::vector<uint8_t> resp = {
          rxBuf[0], rxBuf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
          0x02,     'v',      '6',  0x04, 't',  'e',  's',  't',  0x00, 0x00, 0x01, 0x00, 0x01,
          0xc0,     0x0c,     0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 6, 0, 1,
      };
      co_await mockV6Socket.async_send_to(boost::asio::buffer(resp), senderEp, Omni::Fiber::AsioUseFiber);
    });

    auto v4UpstreamFiber = currentFiber.Spawn("mock_v4_upstream", [&mockV4Socket]() -> Omni::Fiber::Coroutine<void> {
      std::vector<uint8_t> rxBuf(2048);
      boost::asio::ip::udp::endpoint senderEp;
      auto [ec, len] =
          co_await mockV4Socket.async_receive_from(boost::asio::buffer(rxBuf), senderEp, Omni::Fiber::AsioUseFiber);
      if (ec || len < 12) {
        co_return;
      }
      std::vector<uint8_t> resp = {
          rxBuf[0], rxBuf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
          0x02,     'v',      '4',  0x04, 't',  'e',  's',  't',  0x00, 0x00, 0x01, 0x00, 0x01,
          0xc0,     0x0c,     0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 4, 0, 1,
      };
      co_await mockV4Socket.async_send_to(boost::asio::buffer(resp), senderEp, Omni::Fiber::AsioUseFiber);
    });

    auto vpnSplitRule = std::make_shared<VpnSplitRule>();
    auto dnsCacheSplitRule = std::make_shared<VpnSplitRule>();

    Interface::DnsForwarderConfiguration config{
        .Listeners = {Interface::DnsEndpointListenerConfiguration{.DnsCacheSplitRule = dnsCacheSplitRule}},
        .Upstreams =
            {
                {"v6_upstream",
                 {.ServerEndpoints = {ToDnsEndpoint(mockV6Ep)}, .Action = Interface::PolicyRule::ByPassRoute{}}},
                {"v4_upstream",
                 {.ServerEndpoints = {ToDnsEndpoint(mockV4Ep)}, .Action = Interface::PolicyRule::DiscardRoute{}}},
            },
        .DefaultRoute = "v4_upstream",
        .Routes = {{"v6.test", "v6_upstream"}},
    };

    TestDnsForwarderCallbacks callbacks;
    auto forwarder =
        std::make_shared<DnsForwarder>(ioContext.get_executor(), std::move(config), callbacks, vpnSplitRule);
    EXPECT_FALSE(co_await forwarder->Start());

    // Verify GetConfiguration preserves original IPv6 and IPv4 server endpoints and shares single LocalPort per upstream
    auto activeCfg = forwarder->GetConfiguration();
    EXPECT_TRUE(activeCfg.Upstreams.contains("v6_upstream"));
    EXPECT_TRUE(activeCfg.Upstreams.contains("v4_upstream"));
    if (activeCfg.Upstreams.contains("v6_upstream") && activeCfg.Upstreams.contains("v4_upstream")) {
      EXPECT_NE(activeCfg.Upstreams.at("v6_upstream").LocalPort, 0U);
      EXPECT_NE(activeCfg.Upstreams.at("v4_upstream").LocalPort, 0U);
      EXPECT_EQ(activeCfg.Upstreams.at("v6_upstream").ServerEndpoints.size(), 1U);
      if (!activeCfg.Upstreams.at("v6_upstream").ServerEndpoints.empty()) {
        EXPECT_TRUE(std::holds_alternative<Interface::Ip6Address>(
            activeCfg.Upstreams.at("v6_upstream").ServerEndpoints[0].Address));
      }
      EXPECT_EQ(activeCfg.Upstreams.at("v4_upstream").ServerEndpoints.size(), 1U);
      if (!activeCfg.Upstreams.at("v4_upstream").ServerEndpoints.empty()) {
        EXPECT_TRUE(std::holds_alternative<Interface::Ip4Address>(
            activeCfg.Upstreams.at("v4_upstream").ServerEndpoints[0].Address));
      }
    }

    const auto localV4 = boost::asio::ip::make_address_v4("192.168.1.50");
    const auto remoteV4 = boost::asio::ip::make_address_v4("192.168.1.1");
    ConnectionTracker::ConnectionKey dnsKey = ConnectionTracker::Ip4UdpKey{
        .LocalAddress = localV4, .RemoteAddress = remoteV4, .LocalPort = 54100, .RemotePort = 53};
    auto action = dnsCacheSplitRule->Resolve(dnsKey);
    EXPECT_TRUE(std::holds_alternative<Interface::PolicyRule::DnsForwardRoute>(action));
    std::shared_ptr<DnsPacketEndpoint> listener;
    if (std::holds_alternative<Interface::PolicyRule::DnsForwardRoute>(action)) {
      listener = std::get<Interface::PolicyRule::DnsForwardRoute>(action).Listener.lock();
    }
    EXPECT_NE(listener, nullptr);

    if (listener != nullptr) {
      Cancel cancel;

      // 1. Query routed to IPv6 upstream ([::1])
      DnsPacket q6;
      q6.Header.Id = 0x6001;
      q6.Questions.push_back(DnsQuestion{.QName = "v6.test", .QType = static_cast<uint16_t>(DnsType::A)});
      auto pkt6 = BuildUdpReplyPacket(
          UdpPacketMeta{.SrcAddress = remoteV4, .DstAddress = localV4, .SrcPort = 53, .DstPort = 54100},
          SerializeTestPacket(q6));
      EXPECT_TRUE(pkt6.has_value());
      if (pkt6.has_value()) {
        EXPECT_FALSE(co_await listener->Write(*pkt6, cancel));

        Packet reply6;
        EXPECT_FALSE(co_await listener->Read(reply6, cancel));
        auto ext6 = ExtractUdpPayload(reply6.Data());
        EXPECT_TRUE(ext6.has_value());
        if (ext6.has_value()) {
          auto parsed6 = DnsPacket::Parse(ext6->Payload);
          EXPECT_TRUE(parsed6.has_value());
          if (parsed6.has_value()) {
            EXPECT_EQ(parsed6->Header.Id, 0x6001U);
            EXPECT_EQ(parsed6->Answers.size(), 1U);
            if (!parsed6->Answers.empty()) {
              EXPECT_EQ(parsed6->Answers[0].RData, (std::vector<uint8_t>{10, 6, 0, 1}));
            }
          }
        }
      }

      // 2. Query routed to IPv4 upstream (127.0.0.1) via dual-stack socket
      DnsPacket q4;
      q4.Header.Id = 0x4001;
      q4.Questions.push_back(DnsQuestion{.QName = "v4.test", .QType = static_cast<uint16_t>(DnsType::A)});
      auto pkt4 = BuildUdpReplyPacket(
          UdpPacketMeta{.SrcAddress = remoteV4, .DstAddress = localV4, .SrcPort = 53, .DstPort = 54101},
          SerializeTestPacket(q4));
      EXPECT_TRUE(pkt4.has_value());
      if (pkt4.has_value()) {
        EXPECT_FALSE(co_await listener->Write(*pkt4, cancel));

        Packet reply4;
        EXPECT_FALSE(co_await listener->Read(reply4, cancel));
        auto ext4 = ExtractUdpPayload(reply4.Data());
        EXPECT_TRUE(ext4.has_value());
        if (ext4.has_value()) {
          auto parsed4 = DnsPacket::Parse(ext4->Payload);
          EXPECT_TRUE(parsed4.has_value());
          if (parsed4.has_value()) {
            EXPECT_EQ(parsed4->Header.Id, 0x4001U);
            EXPECT_EQ(parsed4->Answers.size(), 1U);
            if (!parsed4->Answers.empty()) {
              EXPECT_EQ(parsed4->Answers[0].RData, (std::vector<uint8_t>{10, 4, 0, 1}));
            }
          }
        }
      }
    }

    listener.reset();
    co_await forwarder->Stop();
    mockV6Socket.close();
    mockV4Socket.close();
    co_await currentFiber.Join(v6UpstreamFiber);
    co_await currentFiber.Join(v4UpstreamFiber);

    testPassed = true;
    co_return;
  });

  ioContext.run();
  EXPECT_TRUE(testPassed);
}

TEST(DnsForwarderTest, DestroyUnstartedDnsEndpointListenerDoesNotAbort) {
  boost::asio::io_context io;
  auto defaultClient = std::make_shared<DnsUpstream>(
      io.get_executor(), "default", std::vector<boost::asio::ip::udp::endpoint>{}, Interface::PolicyRule::ByPassRoute{});
  TestDnsForwarderCallbacks callbacks;
  DnsRouter router(DnsRouter::Configuration{.DefaultRoute = defaultClient, .Routes = {}}, callbacks);
  auto dnsCacheSplitRule = std::make_shared<VpnSplitRule>();

  {
    auto listener = std::make_shared<DnsEndpointListener>(router, dnsCacheSplitRule);
    EXPECT_EQ(listener->GetName(), "DnsEndpointListener");
  }
}
