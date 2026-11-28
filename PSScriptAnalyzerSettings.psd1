@{
    # All default rules at every severity. Any suppression must be made in code with
    # a SuppressMessageAttribute that carries a justification.
    Severity            = @('Error', 'Warning', 'Information')
    IncludeDefaultRules = $true
    ExcludeRules        = @(
        # Informational only; output type attributes add noise to small scripts.
        'PSUseOutputTypeCorrectly'
    )
    Rules               = @{
        # Scripts target Windows PowerShell 5.1 and PowerShell 7.
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.0')
        }
    }
}
