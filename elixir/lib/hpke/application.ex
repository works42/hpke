# SPDX-License-Identifier: Apache-2.0
defmodule HPKE.Application do
  @moduledoc false
  use Application

  @impl true
  def start(_type, _args) do
    path = Application.get_env(:hpke, :executable, bundled_executable())

    cond do
      HPKE.Worker.timeout() not in 1..0xFFFFFFFF ->
        {:error, {:invalid_config, :timeout}}

      is_nil(path) ->
        {:error, :unsupported_platform}

      not is_binary(path) or Path.type(path) != :absolute or not File.regular?(path) ->
        {:error, :invalid_executable}

      true ->
        Supervisor.start_link([{HPKE.Worker, path}], strategy: :one_for_one)
    end
  end

  defp bundled_executable do
    case {:os.type(), List.to_string(:erlang.system_info(:system_architecture))} do
      {{:unix, :linux}, "x86_64-" <> _} -> Application.app_dir(:hpke, "priv/linux-amd64/hpke")
      {{:unix, :linux}, "aarch64-" <> _} -> Application.app_dir(:hpke, "priv/linux-arm64/hpke")
      _ -> nil
    end
  end
end
