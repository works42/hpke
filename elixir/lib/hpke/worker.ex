# SPDX-License-Identifier: Apache-2.0
defmodule HPKE.Worker do
  @moduledoc false
  use GenServer
  alias HPKE.IPC

  @busy_threshold 100

  def start_link(path),
    do: GenServer.start_link(__MODULE__, path, name: __MODULE__, hibernate_after: 1_000)

  def timeout, do: Application.get_env(:hpke, :timeout, 5_000)

  def request(packet) do
    # Shed load before sending a large binary. This is a snapshot, not a hard cap.
    with pid when is_pid(pid) <- Process.whereis(__MODULE__),
         {:message_queue_len, count} <- Process.info(pid, :message_queue_len) do
      if count >= @busy_threshold do
        {:error, :busy}
      else
        limit = timeout()
        GenServer.call(pid, {packet, now() + limit}, limit)
      end
    else
      nil -> {:error, :unavailable}
    end
  catch
    :exit, {:timeout, _} -> {:error, :timeout}
    :exit, _ -> {:error, :unavailable}
  end

  @impl true
  def init(path) do
    Process.flag(:sensitive, true)
    env = for key <- Map.keys(System.get_env()), do: {String.to_charlist(key), false}
    port = Port.open({:spawn_executable, path}, [:binary, :exit_status, packet: 4, env: env])

    case receive_frame(port, 5_000) do
      {:ok, frame} -> if IPC.ready?(frame), do: {:ok, port}, else: {:stop, :hpke_start_failed}
      {:error, reason} -> {:stop, reason}
    end
  rescue
    _ in [ArgumentError, ErlangError] -> {:stop, :hpke_start_failed}
  end

  # IPC v1 has no request IDs. Finish one exchange before reading another call.
  @impl true
  def handle_call({request, deadline}, {caller, _}, port) do
    if deadline <= now() or not Process.alive?(caller) do
      {:reply, {:error, :timeout}, port}
    else
      case exchange(port, request, deadline) do
        {:error, reason} = error when reason in [:timeout, :unavailable, :protocol_error] ->
          {:stop, :normal, error, port}

        result ->
          {:reply, result, port}
      end
    end
  end

  defp exchange(port, {op, expected, packet}, deadline) do
    with true <- Port.command(port, packet, [:nosuspend]),
         {:ok, frame} <- receive_frame(port, max(0, deadline - now())) do
      IPC.decode(op, expected, frame)
    else
      false -> {:error, :unavailable}
      error -> error
    end
  rescue
    ArgumentError -> {:error, :unavailable}
  end

  defp now, do: System.monotonic_time(:millisecond)

  defp receive_frame(port, timeout) do
    receive do
      {^port, {:data, frame}} -> {:ok, frame}
      {^port, _} -> {:error, :unavailable}
    after
      timeout -> {:error, :timeout}
    end
  end

  @impl true
  def handle_info({port, _}, port), do: {:stop, :normal, port}
  def handle_info(_, port), do: {:noreply, port}

  @impl true
  def format_status(status), do: Map.new(status, fn {key, _} -> {key, :redacted} end)
end
