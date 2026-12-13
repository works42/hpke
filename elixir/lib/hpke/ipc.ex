# SPDX-License-Identifier: Apache-2.0
defmodule HPKE.IPC do
  @moduledoc false

  # See native/ipc.h. All integers on the wire are unsigned and big-endian.
  @version 1
  @generate_key_pair 0x01
  @pk 0x02
  @deserialize_public_key 0x03
  @seal_base 0x04
  @open_base 0x05

  @errors %{
    1 => :invalid_input,
    2 => :invalid_public_key,
    3 => :authentication_failed,
    4 => :protocol_error,
    5 => :protocol_error,
    6 => :message_too_large,
    7 => :out_of_memory,
    8 => :internal_error
  }

  def ready?(<<@version, 0, 0>>), do: true
  def ready?(_), do: false

  def generate_key_pair, do: packet(@generate_key_pair, [], nil)
  def pk(sk), do: packet(@pk, [sk], nil)
  def deserialize_public_key(pk), do: packet(@deserialize_public_key, [pk], pk)

  def seal_base(pk, info, aad, pt),
    do: packet(@seal_base, [pk, info, aad, pt], byte_size(pt) + 16)

  def open_base(enc, sk, info, aad, ct),
    do: packet(@open_base, [enc, sk, info, aad, ct], byte_size(ct) - 16)

  # The Port supplies the outer length. Keep large binaries as iodata.
  defp packet(op, fields, expected) do
    data = Enum.map(fields, fn field -> [<<byte_size(field)::32>>, field] end)
    {op, expected, [<<@version, op>> | data]}
  end

  def decode(op, expected, frame) do
    case frame do
      <<@version, ^op, 0, body::binary>> -> success(op, expected, body)
      <<@version, ^op, code>> -> {:error, Map.get(@errors, code, :protocol_error)}
      _ -> {:error, :protocol_error}
    end
  end

  defp success(
         @generate_key_pair,
         _,
         <<64::32, sk::binary-size(64), 1184::32, pk::binary-size(1184)>>
       ) do
    # A retained public key must not keep a reference to the secret response.
    {:ok, {:binary.copy(sk), :binary.copy(pk)}}
  end

  defp success(@pk, _, <<1184::32, pk::binary-size(1184)>>), do: {:ok, pk}
  defp success(@deserialize_public_key, pk, <<1184::32, pk::binary-size(1184)>>), do: {:ok, pk}

  defp success(@seal_base, size, <<1088::32, enc::binary-size(1088), size::32, ct::binary>>)
       when byte_size(ct) == size,
       do: {:ok, {enc, ct}}

  defp success(@open_base, size, <<size::32, pt::binary>>) when byte_size(pt) == size,
    do: {:ok, pt}

  defp success(_, _, _), do: {:error, :protocol_error}
end
