# SPDX-License-Identifier: Apache-2.0
defmodule HPKE do
  @moduledoc """
  Single-message HPKE Base mode with ML-KEM-768, HKDF-SHA384 and AES-256-GCM.

  Arguments follow the JavaScript library's default suite. Use `<<>>` for
  empty info or AAD. Base mode does not authenticate the sender.

      iex> {:ok, {sk, pk}} = HPKE.generate_key_pair()
      iex> {:ok, {enc, ct}} = HPKE.seal_base(pk, "example/v1", <<>>, "hello")
      iex> HPKE.open_base(enc, sk, "example/v1", <<>>, ct)
      {:ok, "hello"}
  """

  alias HPKE.{IPC, Worker}

  @type private_key :: <<_::512>>
  @type public_key :: <<_::9472>>
  @type enc :: <<_::8704>>
  @type reason ::
          :invalid_input
          | :invalid_public_key
          | :authentication_failed
          | :message_too_large
          | :timeout
          | :busy
          | :unavailable
          | :protocol_error
          | :out_of_memory
          | :internal_error
  @type result(value) :: {:ok, value} | {:error, reason()}

  @doc "Generates a 64-byte private seed and a 1184-byte public key."
  @spec generate_key_pair() :: result({private_key(), public_key()})
  def generate_key_pair, do: Worker.request(IPC.generate_key_pair())

  @doc "Derives the public key from a private seed."
  @spec pk(private_key()) :: result(public_key())
  def pk(<<_::binary-size(64)>> = sk), do: Worker.request(IPC.pk(sk))
  def pk(_), do: {:error, :invalid_input}

  @doc "Validates and returns the encoded public key."
  @spec deserialize_public_key(binary()) :: result(public_key())
  def deserialize_public_key(<<_::binary-size(1184)>> = pk),
    do: Worker.request(IPC.deserialize_public_key(pk))

  def deserialize_public_key(_), do: {:error, :invalid_input}

  @doc "Returns a fresh encapsulation and the ciphertext including its authentication tag."
  @spec seal_base(public_key(), binary(), binary(), binary()) :: result({enc(), binary()})
  def seal_base(<<_::binary-size(1184)>> = pk, info, aad, pt)
      when is_binary(info) and is_binary(aad) and is_binary(pt) do
    with :ok <- check_size(info, aad, byte_size(pt)) do
      Worker.request(IPC.seal_base(pk, info, aad, pt))
    end
  end

  def seal_base(_, _, _, _), do: {:error, :invalid_input}

  @doc "Authenticates the ciphertext with the same info and AAD and returns the plaintext."
  @spec open_base(enc(), private_key(), binary(), binary(), binary()) :: result(binary())
  def open_base(<<_::binary-size(1088)>> = enc, <<_::binary-size(64)>> = sk, info, aad, ct)
      when is_binary(info) and is_binary(aad) and is_binary(ct) and byte_size(ct) >= 16 do
    with :ok <- check_size(info, aad, byte_size(ct) - 16) do
      Worker.request(IPC.open_base(enc, sk, info, aad, ct))
    end
  end

  def open_base(_, _, _, _, _), do: {:error, :invalid_input}

  @mib 1024 * 1024
  defp check_size(info, aad, size)
       when byte_size(info) <= @mib and byte_size(aad) <= @mib and size <= 16 * @mib,
       do: :ok

  defp check_size(_, _, _), do: {:error, :message_too_large}
end
