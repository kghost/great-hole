#pragma once

#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>

#include <boost/asio.hpp>

#include "Coroutine.hpp"
#include "Event.hpp"

namespace gh {

namespace detail {

template <typename Result, typename Func, typename Tuple>
auto InvokeBlocking(Func& func, Tuple& args) noexcept -> std::expected<Result, std::exception_ptr> {
  try {
    if constexpr (std::is_void_v<Result>) {
      std::apply(func, std::move(args));
      return {};
    } else {
      return std::apply(func, std::move(args));
    }
  } catch (...) {
    return std::unexpected(std::current_exception());
  }
}

} // namespace detail

/// \brief Dispatches a blocking callable onto \p workerExecutor and suspends the current fiber until
/// it completes, resuming on \p eventLoopExecutor without blocking the event loop.
///
/// Any exception thrown by \p func is captured and rethrown on the resuming fiber.
template <typename Func, typename... Args>
auto RunBlocking(boost::asio::any_io_executor eventLoopExecutor, boost::asio::any_io_executor workerExecutor,
                 Func&& func, Args&&... args)
    -> Omni::Fiber::Coroutine<std::invoke_result_t<std::decay_t<Func>, std::decay_t<Args>...>> {
  using Result = std::invoke_result_t<std::decay_t<Func>, std::decay_t<Args>...>;
  using Outcome = std::expected<Result, std::exception_ptr>;

  auto event = std::make_shared<Omni::Fiber::Event<Outcome>>();
  auto workGuard = boost::asio::make_work_guard(eventLoopExecutor);

  boost::asio::post(
      std::move(workerExecutor),
      [eventLoopExecutor = std::move(eventLoopExecutor), workGuard = std::move(workGuard), event,
       func = std::forward<Func>(func),
       argsTuple = std::make_tuple(std::forward<Args>(args)...)]() mutable -> void {
        auto outcome = detail::InvokeBlocking<Result>(func, argsTuple);
        boost::asio::post(eventLoopExecutor,
                          [event = std::move(event), outcome = std::move(outcome),
                           workGuard = std::move(workGuard)]() mutable -> void {
                            event->Fire(std::move(outcome));
                          });
      });

  auto outcome = co_await *event;
  if (!outcome.has_value()) {
    std::rethrow_exception(outcome.error());
  }
  if constexpr (!std::is_void_v<Result>) {
    co_return std::move(*outcome);
  }
}

/// \brief Dispatches a blocking callable onto a dedicated background thread and suspends the current
/// fiber until it completes, resuming on \p eventLoopExecutor without blocking the event loop.
///
/// Prefer the overload taking an explicit \p workerExecutor (e.g., `boost::asio::thread_pool`) for
/// frequent calls.
template <typename Func, typename... Args>
auto RunBlocking(boost::asio::any_io_executor eventLoopExecutor, Func&& func, Args&&... args)
    -> Omni::Fiber::Coroutine<std::invoke_result_t<std::decay_t<Func>, std::decay_t<Args>...>> {
  using Result = std::invoke_result_t<std::decay_t<Func>, std::decay_t<Args>...>;
  using Outcome = std::expected<Result, std::exception_ptr>;

  auto event = std::make_shared<Omni::Fiber::Event<Outcome>>();
  auto workGuard = boost::asio::make_work_guard(eventLoopExecutor);

  std::jthread worker([eventLoopExecutor = std::move(eventLoopExecutor), workGuard = std::move(workGuard), event,
                       func = std::forward<Func>(func),
                       argsTuple = std::make_tuple(std::forward<Args>(args)...)]() mutable -> void {
    auto outcome = detail::InvokeBlocking<Result>(func, argsTuple);
    boost::asio::post(eventLoopExecutor,
                      [event = std::move(event), outcome = std::move(outcome),
                       workGuard = std::move(workGuard)]() mutable -> void {
                        event->Fire(std::move(outcome));
                      });
  });

  auto outcome = co_await *event;
  worker.join();

  if (!outcome.has_value()) {
    std::rethrow_exception(outcome.error());
  }
  if constexpr (!std::is_void_v<Result>) {
    co_return std::move(*outcome);
  }
}

} // namespace gh
