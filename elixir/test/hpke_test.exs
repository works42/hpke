# SPDX-License-Identifier: Apache-2.0
defmodule HPKETest do
  use ExUnit.Case
  doctest HPKE

  test "key order, derivation and public key validation" do
    {:ok, {sk, pk}} = HPKE.generate_key_pair()
    assert byte_size(sk) == 64
    assert byte_size(pk) == 1184
    assert :binary.referenced_byte_size(pk) == 1184
    assert {:ok, ^pk} = HPKE.pk(sk)
    assert {:ok, ^pk} = HPKE.deserialize_public_key(pk)
    bad = :binary.copy(<<255>>, 1184)
    assert {:error, :invalid_public_key} = HPKE.deserialize_public_key(bad)
    assert {:error, :invalid_public_key} = HPKE.seal_base(bad, "", "", "")
  end

  test "wrong key, info, AAD and tampering fail without breaking the stream" do
    {:ok, {sk, pk}} = HPKE.generate_key_pair()
    {:ok, {other, _}} = HPKE.generate_key_pair()
    {:ok, {enc, ct}} = HPKE.seal_base(pk, "i", "a", "")
    assert byte_size(enc) == 1088
    assert byte_size(ct) == 16

    for args <- [
          [enc, other, "i", "a", ct],
          [enc, sk, "", "a", ct],
          [enc, sk, "i", "", ct],
          [flip(enc), sk, "i", "a", ct],
          [enc, sk, "i", "a", flip(ct)]
        ] do
      assert {:error, :authentication_failed} = apply(HPKE, :open_base, args)
    end

    assert {:ok, ""} = HPKE.open_base(enc, sk, "i", "a", ct)
  end

  defp flip(<<b, bytes::binary>>), do: <<Bitwise.bxor(b, 1), bytes::binary>>

  test "rejects invalid arguments and checks message and metadata limits" do
    {:ok, {sk, pk}} = HPKE.generate_key_pair()
    meta = :binary.copy(<<1>>, 1024 * 1024)
    pt = :binary.copy(meta, 16)
    {:ok, {enc, ct}} = HPKE.seal_base(pk, meta, meta, pt)
    assert {:ok, ^pt} = HPKE.open_base(enc, sk, meta, meta, ct)
    assert {:error, :invalid_input} = HPKE.pk(pk)
    assert {:error, :invalid_input} = HPKE.deserialize_public_key(sk)
    assert {:error, :invalid_input} = HPKE.seal_base(pk, nil, "", "")
    assert {:error, :invalid_input} = HPKE.open_base(sk, enc, "", "", ct)
    assert {:error, :invalid_input} = HPKE.open_base(enc, sk, "", "", <<0::120>>)
    assert {:error, :message_too_large} = HPKE.seal_base(pk, "", "", pt <> "x")
    assert {:error, :message_too_large} = HPKE.open_base(enc, sk, "", "", ct <> "x")
    assert {:error, :message_too_large} = HPKE.seal_base(pk, meta <> "x", "", "")
    assert {:error, :message_too_large} = HPKE.open_base(enc, sk, "", meta <> "x", ct)
  end

  test "concurrent callers share one worker and receive their own replies" do
    worker = Process.whereis(HPKE.Worker)
    {:ok, {sk, pk}} = HPKE.generate_key_pair()

    tasks =
      Task.async_stream(
        1..250,
        fn i ->
          pt = <<i::16>>
          {:ok, {enc, ct}} = HPKE.seal_base(pk, "", "", pt)
          {:ok, ^pt} = HPKE.open_base(enc, sk, "", "", ct)
          :ok
        end,
        max_concurrency: 24
      )

    assert Enum.all?(tasks, &(&1 == {:ok, :ok}))
    assert Process.whereis(HPKE.Worker) == worker
  end
end
