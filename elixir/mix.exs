# SPDX-License-Identifier: Apache-2.0
defmodule HPKE.MixProject do
  use Mix.Project

  @version "0.3.0"
  @source "https://github.com/works42/hpke"

  def project do
    [
      app: :hpke,
      version: @version,
      elixir: "~> 1.17",
      description: "HPKE Base mode for Linux with ML-KEM-768, HKDF-SHA384 and AES-256-GCM",
      source_url: @source,
      docs: [
        main: "readme",
        extras: ["README.md"],
        source_url_pattern: @source <> "/blob/v#{@version}/elixir/%{path}#L%{line}"
      ],
      deps: [{:ex_doc, "~> 0.38", only: :dev, runtime: false}],
      package: [
        licenses: ["Apache-2.0", "MIT"],
        links: %{"GitHub" => @source},
        files: ~w(lib mix.exs README.md LICENSE LICENSE.openssl LICENSE.musl
                  priv/LICENSE priv/LICENSE.openssl priv/LICENSE.musl
                  priv/linux-amd64/hpke priv/linux-arm64/hpke)
      ]
    ]
  end

  def application, do: [mod: {HPKE.Application, []}]
end
