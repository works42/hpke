# SPDX-License-Identifier: Apache-2.0
defmodule HPKE.IPCTest do
  use ExUnit.Case, async: true
  alias HPKE.IPC

  test "all responses require the exact version, opcode, field lengths and frame boundary" do
    sk = :binary.copy(<<1>>, 64)
    pk = :binary.copy(<<2>>, 1184)
    enc = :binary.copy(<<3>>, 1088)
    ct = :binary.copy(<<4>>, 16)

    for {{op, expected, _}, fields, result} <- [
          {IPC.generate_key_pair(), [sk, pk], {:ok, {sk, pk}}},
          {IPC.pk(sk), [pk], {:ok, pk}},
          {IPC.deserialize_public_key(pk), [pk], {:ok, pk}},
          {IPC.seal_base(pk, "", "", ""), [enc, ct], {:ok, {enc, ct}}},
          {IPC.open_base(enc, sk, "", "", ct), [""], {:ok, ""}}
        ] do
      body = for field <- fields, into: <<>>, do: <<byte_size(field)::32, field::binary>>
      frame = <<1, op, 0, body::binary>>
      assert IPC.decode(op, expected, frame) == result

      for bad <- [
            frame <> <<0>>,
            binary_part(frame, 0, byte_size(frame) - 1),
            <<2, op, 0, body::binary>>,
            <<1, 255, 0, body::binary>>,
            <<1, op, 0, 255>> <> binary_part(body, 1, byte_size(body) - 1)
          ] do
        assert IPC.decode(op, expected, bad) == {:error, :protocol_error}
      end
    end

    assert {:error, :protocol_error} =
             IPC.decode(3, pk, <<1, 3, 0, 1184::32, 0::size(1184)-unit(8)>>)
  end

  test "IPC v1 error mapping and strict response validation" do
    errors = [
      :invalid_input,
      :invalid_public_key,
      :authentication_failed,
      :protocol_error,
      :protocol_error,
      :message_too_large,
      :out_of_memory,
      :internal_error
    ]

    for {reason, code} <- Enum.with_index(errors, 1) do
      assert {:error, ^reason} = IPC.decode(5, 0, <<1, 5, code>>)
    end

    for frame <- [<<>>, <<1, 5, 9>>, <<1, 5, 3, 1>>, <<1, 5, 0, 1::32, 0>>] do
      assert {:error, :protocol_error} = IPC.decode(5, 0, frame)
    end
  end
end
