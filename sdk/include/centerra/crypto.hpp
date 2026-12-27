#pragma once
#include "error.hpp"
#include <span>
#include <vector>
#include <cstdint>
#include <memory>
namespace centerra {
using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using View = std::span<const Byte>;
inline View bytes(std::string_view s) { return {reinterpret_cast<const Byte *>(s.data()), s.size()}; }
std::string hex(View);
Bytes random_bytes(size_t);
Bytes sha256(View);
Bytes sha384(View);
class Secret {
    Bytes data_;

  public:
    explicit Secret(Bytes data) : data_(std::move(data)) {}
    ~Secret();
    Secret(Secret &&) noexcept = default;
    Secret(const Secret &) = delete;
    View view() const { return data_; }
};
Secret hkdf(View ikm, View salt, View info);
struct Box {
    Bytes ciphertext, tag;
};
Secret decrypt(View key, View nonce, View aad, View ciphertext, View tag);
struct Signer {
    virtual Bytes public_key() const = 0;
    virtual Bytes sign(View message) const = 0;
    virtual ~Signer() = default;
};
std::unique_ptr<Signer> ephemeral();
namespace detail {
Secret create_private();
std::unique_ptr<Signer> import_private(View);
} // namespace detail
void verify(View public_key, View message, View signature);
namespace detail {
Box encrypt(View key, View nonce, View aad, View plain);
}
} // namespace centerra
