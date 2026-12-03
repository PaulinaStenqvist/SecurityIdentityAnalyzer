[CmdletBinding()]
param(
    [string]$ProjectRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-InputFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Description
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description hittades inte: '$Path'."
    }

    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.Length -eq 0) {
        throw "$Description är tom: '$Path'."
    }
}

function Assert-RequiredFields {
    param(
        [Parameter(Mandatory)]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string[]]$Fields,

        [Parameter(Mandatory)]
        [string]$Context
    )

    $propertyNames = @($InputObject.PSObject.Properties | ForEach-Object { $_.Name })
    $missingFields = @($Fields | Where-Object { $_ -notin $propertyNames })

    if ($missingFields.Count -gt 0) {
        throw "$Context saknar obligatoriska fält: $($missingFields -join ', ')."
    }
}

function Import-UsersCsv {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    Assert-InputFile -Path $Path -Description 'CSV-filen med användare'

    try {
        $users = @(Import-Csv -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop)
    }
    catch {
        throw "Kunde inte läsa CSV-filen '$Path': $($_.Exception.Message)"
    }

    if ($users.Count -eq 0) {
        throw "CSV-filen '$Path' innehåller inga användarrader."
    }

    $requiredFields = @('username', 'last_login', 'status', 'role')
    Assert-RequiredFields -InputObject $users[0] -Fields $requiredFields -Context "CSV-filen '$Path'"

    for ($index = 0; $index -lt $users.Count; $index++) {
        foreach ($field in $requiredFields) {
            $value = $users[$index].$field
            if ([string]::IsNullOrWhiteSpace([string]$value)) {
                $lineNumber = $index + 2
                throw "CSV-filen '$Path' saknar värde i '$field' på rad $lineNumber."
            }
        }
    }

    return $users
}

function Import-EventsJson {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    Assert-InputFile -Path $Path -Description 'JSON-filen med händelser'

    try {
        $document = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 |
            ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Kunde inte läsa JSON-filen '$Path'. Kontrollera JSON-syntaxen. Detaljer: $($_.Exception.Message)"
    }

    if ($null -eq $document -or $document -isnot [pscustomobject]) {
        throw "JSON-filen '$Path' måste ha ett JSON-objekt som rot."
    }

    Assert-RequiredFields -InputObject $document -Fields @('events') -Context "JSON-filen '$Path'"

    if ($document.events -isnot [array]) {
        throw "Fältet 'events' i '$Path' måste vara en JSON-lista."
    }

    $requiredFields = @('user', 'access', 'ip', 'mfa', 'timestamp')
    $stringFields = @('user', 'access', 'ip')

    for ($index = 0; $index -lt $document.events.Count; $index++) {
        $event = $document.events[$index]
        $context = "JSON-filen '$Path', events[$index]"

        if ($null -eq $event -or $event -isnot [pscustomobject]) {
            throw "$context måste vara ett JSON-objekt."
        }

        Assert-RequiredFields -InputObject $event -Fields $requiredFields -Context $context

        foreach ($field in $stringFields) {
            $value = $event.$field
            if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) {
                throw "$context måste ha ett icke-tomt textvärde i '$field'."
            }
        }

        $timestamp = $event.timestamp
        $timestampIsDate = $timestamp -is [datetime] -or $timestamp -is [datetimeoffset]
        $timestampIsNonEmptyString = $timestamp -is [string] -and
            -not [string]::IsNullOrWhiteSpace($timestamp)
        if (-not ($timestampIsDate -or $timestampIsNonEmptyString)) {
            throw "$context måste ha en tidsstämpel i 'timestamp'."
        }

        if ($event.mfa -isnot [bool]) {
            throw "$context måste ha true eller false i 'mfa'."
        }
    }

    return $document.events
}

function Get-UserSummary {
    param(
        [Parameter(Mandatory)]
        [object[]]$Users
    )

    $activeUsers = @($Users | Where-Object { $_.status -eq 'active' })
    $disabledUsers = @($Users | Where-Object { $_.status -eq 'disabled' })
    $administrators = @($Users | Where-Object { $_.role -eq 'admin' })
    $activeAdministrators = @($Users | Where-Object {
        $_.status -eq 'active' -and $_.role -eq 'admin'
    })

    return [pscustomobject]@{
        TotalUsers             = $Users.Count
        ActiveUsers            = $activeUsers.Count
        DisabledUsers          = $disabledUsers.Count
        Administrators         = $administrators.Count
        ActiveAdministrators   = $activeAdministrators.Count
    }
}

function New-SecurityFinding {
    param(
        [Parameter(Mandatory)]
        [string]$RuleID,

        [Parameter(Mandatory)]
        [string]$Username,

        [Parameter(Mandatory)]
        [string]$IPAddress,

        [Parameter(Mandatory)]
        [string]$Priority,

        [Parameter(Mandatory)]
        [string]$Description
    )

    return [pscustomobject]@{
        RuleID      = $RuleID
        Username    = $Username
        IPAddress   = $IPAddress
        Priority    = $Priority
        Description = $Description
    }
}

function Invoke-SecurityRules {
    param(
        [Parameter(Mandatory)]
        [object[]]$Users,

        [Parameter(Mandatory)]
        [object[]]$Events
    )

    $usersByName = @{}
    foreach ($user in $Users) {
        $normalizedUsername = $user.username.Trim().ToLowerInvariant()
        if ($usersByName.ContainsKey($normalizedUsername)) {
            throw "CSV-filen innehåller duplicerat användarnamn efter normalisering: '$($user.username)'."
        }

        $usersByName[$normalizedUsername] = $user
    }

    $findings = [System.Collections.Generic.List[object]]::new()
    $failedAttemptsByIdentityAndIp = @{}

    foreach ($event in $Events) {
        $username = $event.user.Trim()
        $normalizedUsername = $username.ToLowerInvariant()
        $userExists = $usersByName.ContainsKey($normalizedUsername)
        $user = if ($userExists) { $usersByName[$normalizedUsername] } else { $null }
        $access = $event.access.Trim()
        $ipAddress = $event.ip.Trim()

        if (-not $userExists) {
            $findings.Add((New-SecurityFinding `
                -RuleID 'R3' `
                -Username $username `
                -IPAddress $ipAddress `
                -Priority 'WARNING' `
                -Description 'Authentication event references an account missing from users.csv'))
        }

        if ($userExists -and $user.status.Trim() -ieq 'disabled' -and $access -ieq 'successful') {
            $findings.Add((New-SecurityFinding `
                -RuleID 'R1' `
                -Username $username `
                -IPAddress $ipAddress `
                -Priority 'HIGH' `
                -Description 'Disabled account authenticated successfully'))
        }

        if ($userExists -and $user.role.Trim() -ieq 'admin' -and
            $access -ieq 'successful' -and -not $event.mfa) {
            $findings.Add((New-SecurityFinding `
                -RuleID 'R2' `
                -Username $username `
                -IPAddress $ipAddress `
                -Priority 'HIGH' `
                -Description 'Administrator authenticated successfully without MFA'))
        }

        if ($userExists -and $user.status.Trim() -ieq 'disabled' -and $access -ieq 'failed') {
            $findings.Add((New-SecurityFinding `
                -RuleID 'R5' `
                -Username $username `
                -IPAddress $ipAddress `
                -Priority 'WARNING' `
                -Description 'Disabled account authentication failed'))
        }

        if ($access -ieq 'failed') {
            if (-not $failedAttemptsByIdentityAndIp.ContainsKey($normalizedUsername)) {
                $failedAttemptsByIdentityAndIp[$normalizedUsername] = @{}
            }

            $attemptsForUsername = $failedAttemptsByIdentityAndIp[$normalizedUsername]
            if (-not $attemptsForUsername.ContainsKey($ipAddress)) {
                $attemptsForUsername[$ipAddress] = [pscustomobject]@{
                    Username  = $username
                    IPAddress = $ipAddress
                    Count     = 0
                }
            }

            $attemptsForUsername[$ipAddress].Count++
        }
    }

    foreach ($attemptsForUsername in $failedAttemptsByIdentityAndIp.Values) {
        foreach ($attempts in $attemptsForUsername.Values) {
            if ($attempts.Count -ge 3) {
                $findings.Add((New-SecurityFinding `
                    -RuleID 'R4' `
                    -Username $attempts.Username `
                    -IPAddress $attempts.IPAddress `
                    -Priority 'WARNING' `
                    -Description "At least three failed authentication attempts for the same account and IP ($($attempts.Count) attempts)"))
            }
        }
    }

    return @($findings | Sort-Object RuleID, Username, IPAddress)
}

function Write-AnalysisLog {
    param(
        [Parameter(Mandatory)]
        [string]$LogPath,

        [Parameter(Mandatory)]
        [string]$Message
    )

    $timestamp = [DateTimeOffset]::UtcNow.ToString('o')
    Add-Content -LiteralPath $LogPath -Value "$timestamp $Message" -Encoding UTF8 -ErrorAction Stop
}

function Export-AnalysisReports {
    param(
        [Parameter(Mandatory)]
        [string]$OutputDirectory,

        [Parameter(Mandatory)]
        [object[]]$Findings
    )

    $csvPath = Join-Path $OutputDirectory 'security_report.csv'
    $jsonPath = Join-Path $OutputDirectory 'findings.json'

    if ($Findings.Count -eq 0) {
        Set-Content -LiteralPath $csvPath -Value 'RuleID,Username,IPAddress,Priority,Description' -Encoding UTF8 -ErrorAction Stop
        $json = '[]'
    }
    else {
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            $Findings | Export-Csv -LiteralPath $csvPath -Encoding UTF8 -Force -ErrorAction Stop
        }
        else {
            $Findings | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8 -Force -ErrorAction Stop
        }

        $jsonFindings = @($Findings | ForEach-Object {
            [pscustomobject]@{
                rule_id     = $_.RuleID
                username    = $_.Username
                ip_address  = $_.IPAddress
                priority    = $_.Priority
                description = $_.Description
            }
        })
        $json = ConvertTo-Json -InputObject $jsonFindings -Depth 4
    }

    Set-Content -LiteralPath $jsonPath -Value $json -Encoding UTF8 -ErrorAction Stop
}

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}

$inputDirectory = Join-Path $ProjectRoot 'input'
$usersPath = Join-Path $inputDirectory 'users.csv'
$eventsPath = Join-Path $inputDirectory 'events.json'
$outputDirectory = Join-Path $ProjectRoot 'output'
$logPath = Join-Path $outputDirectory 'analysis.log'
$reportPaths = @(
    (Join-Path $outputDirectory 'security_report.csv')
    (Join-Path $outputDirectory 'findings.json')
)

try {
    New-Item -ItemType Directory -Path $outputDirectory -Force -ErrorAction Stop | Out-Null
    Write-AnalysisLog -LogPath $logPath -Message 'Analysis run started.'
    Write-AnalysisLog -LogPath $logPath -Message "Input files: '$usersPath' and '$eventsPath'."

    foreach ($reportPath in $reportPaths) {
        if (Test-Path -LiteralPath $reportPath) {
            Remove-Item -LiteralPath $reportPath -Force -ErrorAction Stop
        }
    }

    $users = @(Import-UsersCsv -Path $usersPath)
    Write-AnalysisLog -LogPath $logPath -Message "Loaded $($users.Count) user records."

    $events = @(Import-EventsJson -Path $eventsPath)
    Write-AnalysisLog -LogPath $logPath -Message "Loaded $($events.Count) authentication events."

    $userSummary = Get-UserSummary -Users $users
    $findings = @(Invoke-SecurityRules -Users $users -Events $events)
    Write-AnalysisLog -LogPath $logPath -Message "Identified $($findings.Count) security findings."
    foreach ($finding in $findings) {
        Write-AnalysisLog -LogPath $logPath -Message "Finding $($finding.RuleID): user '$($finding.Username)', IP '$($finding.IPAddress)', priority $($finding.Priority)."
    }

    Export-AnalysisReports -OutputDirectory $outputDirectory -Findings $findings
    Write-AnalysisLog -LogPath $logPath -Message 'Wrote security_report.csv and findings.json.'
    Write-AnalysisLog -LogPath $logPath -Message 'Analysis run completed.'

    Write-Output "Inläsning klar: $($users.Count) användare och $($events.Count) händelser."
    Write-Output "Kontosammanställning:"
    Write-Output "  Användarkonton totalt: $($userSummary.TotalUsers)"
    Write-Output "  Aktiva konton: $($userSummary.ActiveUsers)"
    Write-Output "  Inaktiverade konton: $($userSummary.DisabledUsers)"
    Write-Output "  Administratörskonton totalt: $($userSummary.Administrators)"
    Write-Output "  Aktiva administratörskonton: $($userSummary.ActiveAdministrators)"
    Write-Output "Regelträffar: $($findings.Count)"
    foreach ($finding in $findings) {
        Write-Output "  $($finding.RuleID) $($finding.Username) $($finding.IPAddress) $($finding.Priority): $($finding.Description)"
    }
}
catch {
    $failureMessage = $_.Exception.Message
    $logFailureMessage = $null

    if (Test-Path -LiteralPath $outputDirectory -PathType Container) {
        try {
            Write-AnalysisLog -LogPath $logPath -Message "Technical error: $failureMessage"
        }
        catch {
            $logFailureMessage = $_.Exception.Message
        }
    }

    [Console]::Error.WriteLine("Fel: {0}", $failureMessage)
    if ($null -ne $logFailureMessage) {
        [Console]::Error.WriteLine("Kunde inte skriva till körloggen: {0}", $logFailureMessage)
    }
    exit 1
}