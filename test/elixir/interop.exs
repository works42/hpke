# SPDX-License-Identifier: Apache-2.0
# Exchange ephemeral test data with the npm SDK over private pipes.
info = <<0, 255>>
aad = <<1, 0>>
message = <<0, 1, 2, 255>>
{:ok, {sk, pk}} = HPKE.generate_key_pair()
{:ok, {enc, ct}} = HPKE.seal_base(pk, info, aad, message)

node =
  Port.open({:spawn_executable, System.find_executable("node")}, [
    :binary,
    :exit_status,
    packet: 4,
    args: [Path.join(__DIR__, "interop.mjs")]
  ])

true = Port.command(node, [sk, pk, enc, ct])

receive do
  {^node,
   {:data,
    <<seed::binary-size(64), public::binary-size(1184), wrapping::binary-size(1088),
      ciphertext::binary-size(20), reply_enc::binary-size(1088), reply_ct::binary-size(20)>>}} ->
    {:ok, ^public} = HPKE.pk(seed)
    {:ok, ^public} = HPKE.deserialize_public_key(public)
    {:ok, ^message} = HPKE.open_base(wrapping, seed, info, aad, ciphertext)
    {:ok, ^message} = HPKE.open_base(reply_enc, sk, info, aad, reply_ct)

  {^node, _} ->
    raise "npm peer exited early"
after
  15_000 -> raise "npm interop timed out"
end

receive do
  {^node, {:exit_status, 0}} -> IO.puts("Elixir and WASM interoperability passed")
  {^node, _} -> raise "npm peer failed"
after
  5_000 -> raise "npm peer did not exit"
end
