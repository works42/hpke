# SPDX-License-Identifier: Apache-2.0
defmodule HPKE.WorkerTest do
  use ExUnit.Case
  @moduletag :capture_log

  setup do
    original = Application.get_all_env(:hpke)
    {_, path} = Port.info(:sys.get_state(HPKE.Worker), :name)
    :ok = Application.stop(:hpke)

    on_exit(fn ->
      Application.stop(:hpke)
      for key <- [:timeout, :executable], do: Application.delete_env(:hpke, key)
      for {key, value} <- original, do: Application.put_env(:hpke, key, value)
      :ok = Application.start(:hpke)
    end)

    %{native: List.to_string(path)}
  end

  test "returns an error while stopped and rejects invalid configuration" do
    assert {:error, :unavailable} = HPKE.generate_key_pair()
    Application.put_env(:hpke, :timeout, 0)
    assert {:error, {:invalid_config, :timeout}} = HPKE.Application.start(:normal, [])
    assert {:error, _} = Application.start(:hpke)
  end

  test "rejects a request before enqueueing it when the worker is busy" do
    :ok = Application.start(:hpke)
    worker = Process.whereis(HPKE.Worker)
    :ok = :sys.suspend(worker)

    try do
      for _ <- 1..100, do: send(worker, :queued)
      assert {:error, :busy} = HPKE.generate_key_pair()
      assert {:message_queue_len, 100} = Process.info(worker, :message_queue_len)
    after
      :ok = :sys.resume(worker)
    end

    :sys.get_state(worker)
    assert {:ok, _} = HPKE.generate_key_pair()
  end

  @tag :tmp_dir
  test "requires READY before accepting requests", %{tmp_dir: dir} do
    path = script(dir, "printf '\\000\\000\\000\\003\\002\\000\\000'")
    Application.put_env(:hpke, :executable, path)
    assert {:error, _} = Application.start(:hpke)
  end

  for {reason, action} <- [
        timeout: "exec /bin/cat >/dev/null",
        unavailable: "exit 1",
        protocol_error: "printf '\\000\\000\\000\\003\\001\\002\\003'; exec /bin/cat >/dev/null"
      ] do
    @tag :tmp_dir
    test "discards a broken stream on #{reason} and restarts", %{tmp_dir: dir, native: native} do
      path =
        script(dir, """
        if [ -f "$0.started" ]; then exec "$0.real"; fi
        : > "$0.started"
        printf '\\000\\000\\000\\003\\001\\000\\000'
        /bin/dd bs=1 count=6 >/dev/null 2>&1
        #{unquote(action)}
        """)

      File.ln_s!(native, path <> ".real")
      Application.put_env(:hpke, :executable, path)
      Application.put_env(:hpke, :timeout, 250)
      :ok = Application.start(:hpke)
      old = Process.whereis(HPKE.Worker)
      monitor = Process.monitor(old)
      assert {:error, unquote(reason)} = HPKE.generate_key_pair()
      assert_receive {:DOWN, ^monitor, :process, ^old, _}, 1000
      assert :ok = wait_for_worker()
      assert {:ok, _} = HPKE.generate_key_pair()
    end
  end

  defp wait_for_worker(attempts \\ 100)
  defp wait_for_worker(0), do: :timeout

  defp wait_for_worker(attempts) do
    if Process.whereis(HPKE.Worker) do
      :ok
    else
      Process.sleep(10)
      wait_for_worker(attempts - 1)
    end
  end

  defp script(dir, body) do
    path = Path.join(dir, "stub")
    File.write!(path, "#!/bin/sh\n" <> body <> "\n")
    File.chmod!(path, 0o755)
    path
  end
end
