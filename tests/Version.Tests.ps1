#requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Verifies single-source toolkit version parity across VERSION, CHANGELOG.md, entry-point scripts,
# and scripts/Build-AvdToolkitRelease.ps1.

BeforeAll {
  $script:root = Split-Path $PSScriptRoot -Parent
  $script:versionPath = Join-Path $script:root 'VERSION'
  $script:version = (Get-Content -LiteralPath $script:versionPath -Raw).Trim()
}

Describe 'Single-source toolkit version' {
  It 'defines a valid SemVer version in VERSION matching the latest released CHANGELOG heading' {
    $script:versionPath | Should -Exist
    $script:version | Should -Match '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
    $changelog = Get-Content -LiteralPath (Join-Path $script:root 'CHANGELOG.md') -Raw
    $m = [regex]::Match($changelog, '(?m)^## \[(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\]')
    $m.Success | Should -BeTrue
    $m.Groups[1].Value | Should -Be $script:version
  }

  It 'wires VERSION into collector, facts, validator, and drift without hardcoded 1.2.0' {
    $checks = @(
      @{ File = 'avd_current_state_collector.ps1'; Var = 'CollectorVersion' },
      @{ File = 'avd_current_state_facts.ps1';     Var = 'FactsVersion' },
      @{ File = 'avd_deployment_validator.ps1';    Var = 'ValidatorVersion' },
      @{ File = 'avd_current_state_drift.ps1';     Var = 'DriftVersion' }
    )
    foreach ($c in $checks) {
      $raw = Get-Content -LiteralPath (Join-Path $script:root $c.File) -Raw
      $raw | Should -Match "\`$script:$($c.Var)\s*=\s*\(Get-Content -LiteralPath \(Join-Path \`$PSScriptRoot 'VERSION'\) -Raw\)\.Trim\(\)" -Because $c.File
      $raw | Should -Not -Match "\`$script:$($c.Var)\s*=\s*'1\.2\.0'" -Because $c.File
    }
  }

  It 'includes VERSION in Build-AvdToolkitRelease.ps1 staging' {
    $builder = Get-Content -LiteralPath (Join-Path $script:root 'scripts/Build-AvdToolkitRelease.ps1') -Raw
    $builder | Should -Match "'VERSION'"
  }
}

Describe 'Release workflow supply-chain hardening (R3)' {
  BeforeAll {
    $script:wfPath = Join-Path $script:root '.github/workflows/release-inspect.yml'
    $script:wf = Get-Content -LiteralPath $script:wfPath -Raw
  }

  It 'sets timeout-minutes and avoids external package installs in the attesting job' {
    $script:wf | Should -Match '(?m)^\s+timeout-minutes:\s*\d+'
    $script:wf | Should -Not -Match 'Install-Module'
    $script:wf | Should -Not -Match 'pip\s+install'
    $script:wf | Should -Not -Match 'npm\s+install'
    $script:wf | Should -Not -Match '-SkipPublisherCheck'
  }

  It 'checks VERSION parity, verifies green check-runs on GITHUB_SHA, and SHA-pins attestation' {
    $script:wf | Should -Match '\$\{TAG#v\}'
    $script:wf | Should -Match 'commits/\$GITHUB_SHA/check-runs'
    $script:wf | Should -Match 'actions/attest-build-provenance@[0-9a-f]{40}'
  }

  It 'escapes literal $0 in the release-notes heredoc so bash does not expand runner script path' {
    $script:wf | Should -Not -Match '(?<!\\)\$0/mo'
    $script:wf | Should -Match '\\\$0/mo'
  }
}
