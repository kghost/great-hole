# Windows Network Redirection (WinDivert)

The Windows network redirection implementation provides the Windows-specific network data plane redirection using the WinDivert driver. It exposes a `WinDivert` endpoint, which acts as a TUN device implementation using user-mode packet redirection.

## Integration & CMake Usage

This module is integrated directly into the `great-hole-core` static library targets on Windows platforms:

- `great-hole-core`: The standard release/debug static library.
- `great-hole-core-asan`: The address-sanitized static library.

To link against this implementation, simply link against `great-hole-core` in your CMake configuration:

```cmake
# Standard variant
target_link_libraries(your-target PRIVATE great-hole-core)

# ASAN variant
target_link_libraries(your-target-asan PRIVATE great-hole-core-asan)
```

## Public API Reference

The primary class exposed by this module is [WinDivert](src/core/windows/WinDivert.hpp).

### `gh::WinDivert`

A `gh::Endpoint` implementation that handles network traffic capturing and injection on Windows.

- **Constructor**:
  ```cpp
  WinDivert(boost::asio::any_io_executor executor, std::string name, WinDivertRouteCallback& callback);
  ```

  - `executor`: The Boost.Asio I/O executor to associate with asynchronous operations.
  - `name`: A descriptive name identifier for logging and debugging purposes.
  - `callback`: Routing callback used to evaluate outbound and inbound packets.

## Debugging Packet Capture (`.pcapng`)

- `GREATHOLE_WINDIVERT_PCAP`: Set to a `.pcapng` output file path (e.g., `GREATHOLE_WINDIVERT_PCAP=windivert.pcapng`) to enable packet capture in PCAPNG format (`LINKTYPE_RAW`), including per-interface IDs (`if<IfIdx>`), packet direction (`Inbound` / `Outbound` via `epb_flags`), and routing decision comments (`epb_comment`).
- `GREATHOLE_WINDIVERT_PCAP_MASK`: Optional decimal or hex bitmask selecting which packet types to record (defaults to `0x0101`, i.e., Outbound Forward + Inbound Inject, if unset). Byte 0 (`0x00FF`) is reserved for outbound and byte 1 (`0xFF00`) for inbound:
  - `0x0001` (`1 << 0`): Outbound Forward
  - `0x0002` (`1 << 1`): Outbound Discard
  - `0x0004` (`1 << 2`): Outbound Bypass
  - `0x0100` (`1 << 8`): Inbound Inject
  - `0x0200` (`1 << 9`): Inbound Discard
  - Example: `GREATHOLE_WINDIVERT_PCAP_MASK=0xFFFFFFFF` records all packet types.

- **Methods**:
  - `void SetConnectionTracker(std::shared_ptr<ConnectionTracker> tracker) override`:
    Registers the connection tracker instance used to evaluate routes (`Bypass`, `Discard`, or redirection mark).
  - `Omni::Fiber::Coroutine<ErrorCode> Read(Packet& p, Cancel& c) override`:
    Asynchronously reads a captured network packet from the WinDivert handle.
  - `Omni::Fiber::Coroutine<ErrorCode> Write(Packet& p, Cancel& c) override`:
    Asynchronously writes/injects a network packet back into the Windows network stack.

## Dependencies

- **WinDivert**: The WinDivert user-mode packet redirection library.
- **Boost**: Uses Boost.Asio for asynchronous I/O and Boost.Log for diagnostics.
- **omni-fiber**: Integration with the dynamic fiber execution runtime.
