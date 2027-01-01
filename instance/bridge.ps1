<#
.SYNOPSIS
  Plasma frozen-instance bridge for PowerShell-only endpoints.

.DESCRIPTION
  Executes one probe from needle_menu.json against the local normalized
  event store. Pydantic is a build-time artifact; this file carries the
  generated shape checks that enforce the same contract at runtime.

  Contract: read-only probes, ROW_CAP rows per answer, errors are data,
  the event store is chosen by -EventsPath then $env:PLASMA_EVENTS then
  C:\ProgramData\Plasma\data\events.jsonl.

.EXAMPLE
  .\bridge.ps1 -Tool plasma_overview
  .\bridge.ps1 -Tool plasma_alerts -ArgsJson '{"severity":"critical"}'
  .\bridge.ps1 -Coverage
#>
[CmdletBinding()]
param(
    [string]$Tool,
    [string]$ArgsJson = '{}',
    [string]$EventsPath = $env:PLASMA_EVENTS,
    [string]$Root = $env:PLASMA_ROOT,
    [switch]$Coverage,
    [switch]$List
)

$ErrorActionPreference = 'Stop'
$ROW_CAP = 25
$KINDS = @('alert','auth','dns','file','image_load','network','process','registry')
$SEVERITIES = @('info','low','medium','high','critical')
$SOURCES = @('sentinel','sysmon','sealighter','whids','plasma','tap','dtrace','canary','memory')
$ACTIONS = @('allowed','blocked','quarantined','killed','logged')
$DIGEST_FIELDS = @('ts','host','source','kind','event_id','severity','user','process','pid','parent','cmdline','dest_ip','dest_port','dns_query','file_path','file_hash','registry_path','technique','alert_id','score','action','description')

$script:Validation = @{ parsed = 0; failed = 0; errors = @() }

function Resolve-EventsPath {
    if ($EventsPath) { return $EventsPath }
    $candidates = @()
    $candidates += (Join-Path $PSScriptRoot 'events.jsonl')
    $candidates += (Join-Path (Split-Path $PSScriptRoot -Parent) 'samples/plasma_events.jsonl')
    if ($env:ProgramData) { $candidates += (Join-Path $env:ProgramData 'Plasma/data/events.jsonl') }
    $candidates += '/var/lib/plasma/events.jsonl'
    foreach ($c in $candidates) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }
    return $candidates[0]
}

function Test-EventShape {
    param($Row)
    if ($null -eq $Row) { return 'null row' }
    foreach ($f in @('ts','host','source','kind','event_id','severity')) {
        if ($null -eq $Row.$f -or "$($Row.$f)" -eq '') { return "missing $f" }
    }
    if ($Row.host -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') { return 'bad host' }
    if ($Row.source -notin $SOURCES) { return "bad source: $($Row.source)" }
    if ($Row.kind -notin $KINDS) { return "bad kind: $($Row.kind)" }
    if ($Row.severity -notin $SEVERITIES) { return "bad severity: $($Row.severity)" }
    if (-not ($Row.event_id -as [int])) { return 'bad event_id' }
    if ($null -ne $Row.technique -and $Row.technique -notmatch '^T\d{4}(\.\d{3})?$') { return 'bad technique' }
    if ($null -ne $Row.file_hash -and $Row.file_hash -notmatch '^[A-Fa-f0-9]{64}$') { return 'bad file_hash' }
    if ($null -ne $Row.score -and ([double]$Row.score -lt 0 -or [double]$Row.score -gt 1)) { return 'bad score' }
    if ($null -ne $Row.dest_port -and ([int]$Row.dest_port -lt 0 -or [int]$Row.dest_port -gt 65535)) { return 'bad dest_port' }
    if ($null -ne $Row.action -and $Row.action -notin $ACTIONS) { return 'bad action' }
    return $null
}

function Read-Events {
    $path = Resolve-EventsPath
    if (-not (Test-Path -LiteralPath $path)) {
        return @{ rows = @(); error = "event store not found: $path" }
    }
    $rows = @()
    $script:Validation = @{ parsed = 0; failed = 0; errors = @() }
    foreach ($line in [System.IO.File]::ReadLines($path)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $obj = $line | ConvertFrom-Json } catch {
            $script:Validation.failed++
            if ($script:Validation.errors.Count -lt 5) { $script:Validation.errors += "json: $($_.Exception.Message)" }
            continue
        }
        $problem = Test-EventShape $obj
        if ($problem) {
            $script:Validation.failed++
            if ($script:Validation.errors.Count -lt 5) { $script:Validation.errors += $problem }
        } else {
            $rows += $obj
            $script:Validation.parsed++
        }
    }
    return @{ rows = $rows; error = $null }
}

function Get-Digest {
    param($Row)
    $out = [ordered]@{}
    foreach ($f in $DIGEST_FIELDS) {
        if ($null -ne $Row.$f -and "$($Row.$f)" -ne '') { $out[$f] = $Row.$f }
    }
    [pscustomobject]$out
}

function Get-Capped {
    param($Rows)
    @($Rows | Select-Object -First $ROW_CAP | ForEach-Object { Get-Digest $_ })
}

function Sort-Newest { param($Rows) @($Rows | Sort-Object -Property ts -Descending) }

function Match-Text {
    param($Value, $Needle)
    if (-not $Needle) { return $true }
    return ("$Value" -like "*$Needle*")
}

function Get-CountMap {
    param($Rows, [scriptblock]$Key)
    $map = [ordered]@{}
    foreach ($r in $Rows) {
        $k = & $Key $r
        if ($null -eq $k -or "$k" -eq '') { $k = 'unknown' }
        if ($map.Contains($k)) { $map[$k] = [int]$map[$k] + 1 } else { $map[$k] = 1 }
    }
    $map.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First $ROW_CAP |
        ForEach-Object { [pscustomobject]@{ name = $_.Key; count = $_.Value } }
}

function Get-EntityValue {
    param($Row, $Kind)
    switch ($Kind) {
        'host' { $Row.host }
        'process' { $Row.process }
        'parent' { $Row.parent }
        'user' { $Row.user }
        'ip' { $Row.dest_ip }
        'dns' { $Row.dns_query }
        'file' { $Row.file_path }
        'registry' { $Row.registry_path }
        'technique' { $Row.technique }
    }
}

# ---------------------------------------------------------------------------
# Artifact-backed probes (2.4.0) - read-only views of saved Plasma state
# ---------------------------------------------------------------------------

$SEVERITIES = @('info','low','medium','high','critical')
$ITDR_TYPES = @(
    'itdr_privileged_path','itdr_mfa_missing_privileged',
    'itdr_stale_privileged','itdr_privileged_password_age',
    'itdr_disabled_privileged_member','itdr_service_account_privileged',
    'itdr_service_account_old_secret','itdr_kerberoastable_service'
)
$QUEUE_STATUSES = @('queued','running','retry','succeeded','failed','cancelled','partial')
$PLAYBOOK_STATUSES = @('succeeded','awaiting_approval','failed','running')
$ENTERPRISE_MODULES = @(
    'assess','rbac','policy','connectors','fleetjobs','intel','compliance',
    'k8s','crypto','itdr','sbom','ha','playflow','ecosystem','tenants','supply'
)

function Resolve-PlasmaRoot {
    if ($Root) { return $Root }
    if ($env:PLASMA_ROOT) { return $env:PLASMA_ROOT }
    if ($env:PLASMA_EVENTS) {
        $p = [string]$env:PLASMA_EVENTS
        if ((Split-Path $p -Leaf) -ieq 'events.jsonl' -and
            (Split-Path (Split-Path $p -Parent) -Leaf) -ieq 'data') {
            return (Split-Path (Split-Path $p -Parent) -Parent)
        }
    }
    if ($env:ProgramData) { return (Join-Path $env:ProgramData 'Plasma') }
    return '/var/lib/plasma'
}

function Get-RootArtifactPath {
    param([string]$Rel)
    $sep = [IO.Path]::DirectorySeparatorChar
    return [IO.Path]::Combine((Resolve-PlasmaRoot), $Rel.Replace('/', $sep))
}

function ConvertFrom-PlasmaJson {
    param([string]$Text)
    $cmd = Get-Command ConvertFrom-Json
    if ($cmd.Parameters.Keys -contains 'DateKind') {
        return ($Text | ConvertFrom-Json -DateKind String)
    }
    return ($Text | ConvertFrom-Json)
}

function Read-PlasmaArtifact {
    param([string]$Rel)
    $path = Get-RootArtifactPath $Rel
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return @{ exists = $false; doc = $null; error = 'missing' }
    }
    try {
        $info = Get-Item -LiteralPath $path
        if ($info.Length -gt 2000000) {
            return @{ exists = $true; doc = $null; error = "artifact too large: $Rel" }
        }
        $text = [IO.File]::ReadAllText($path, [Text.Encoding]::UTF8)
        $doc = ConvertFrom-PlasmaJson $text
        return @{ exists = $true; doc = $doc; error = $null }
    } catch {
        return @{ exists = $true; doc = $null; error = ("invalid artifact ${Rel}: " + $_.Exception.Message) }
    }
}

function ConvertTo-PyJsonString {
    param([string]$Text)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        switch ($code) {
            34 { [void]$sb.Append('\"') }
            92 { [void]$sb.Append('\\') }
            8  { [void]$sb.Append('\b') }
            12 { [void]$sb.Append('\f') }
            10 { [void]$sb.Append('\n') }
            13 { [void]$sb.Append('\r') }
            9  { [void]$sb.Append('\t') }
            default {
                if ($code -lt 32) { [void]$sb.Append(('\u{0:x4}' -f $code)) }
                else { [void]$sb.Append($ch) }
            }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-PyNumber {
    param($Value)
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte]) {
        return "$Value"
    }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($Value -is [decimal]) {
        $d = [decimal]$Value
        if ($d -eq [math]::Truncate($d)) { return $d.ToString([Globalization.CultureInfo]::InvariantCulture) + '.0' }
        return $d.ToString($inv)
    }
    if ($Value -is [double] -or $Value -is [single]) {
        $d = [double]$Value
        if ([double]::IsInfinity($d) -or [double]::IsNaN($d)) { return 'null' }
        if ($d -eq [math]::Truncate($d) -and [math]::Abs($d) -lt 1e16) {
            return $d.ToString('0.0', $inv)
        }
        return $d.ToString('R', $inv)
    }
    return "$Value"
}

function Sort-OrdinalStrings {
    param([string[]]$Items)
    $arr = [string[]]@($Items)
    for ($i = 1; $i -lt $arr.Length; $i++) {
        $key = $arr[$i]; $j = $i - 1
        while ($j -ge 0 -and [string]::CompareOrdinal($arr[$j], $key) -gt 0) {
            $arr[$j + 1] = $arr[$j]; $j--
        }
        $arr[$j + 1] = $key
    }
    return ,$arr
}

function ConvertTo-CanonicalJson {
    param($Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [datetime]) {
        $dt = $Value.ToUniversalTime()
        $inv = [Globalization.CultureInfo]::InvariantCulture
        $fmt = if ($dt.Millisecond -eq 0) { "yyyy-MM-dd'T'HH:mm:ss'Z'" } else { "yyyy-MM-dd'T'HH:mm:ss.fff'Z'" }
        return (ConvertTo-PyJsonString ($dt.ToString($fmt, $inv)))
    }
    if ($Value -is [string]) { return (ConvertTo-PyJsonString $Value) }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or
        $Value -is [decimal] -or $Value -is [single] -or $Value -is [int16] -or
        $Value -is [byte]) {
        return (ConvertTo-PyNumber $Value)
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $keys = Sort-OrdinalStrings ([string[]]@($Value.Keys | ForEach-Object { [string]$_ }))
        $parts = @()
        foreach ($k in $keys) {
            $parts += (ConvertTo-PyJsonString $k) + ':' + (ConvertTo-CanonicalJson $Value[$k])
        }
        return '{' + ($parts -join ',') + '}'
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $props = Sort-OrdinalStrings ([string[]]@($Value.PSObject.Properties | ForEach-Object { $_.Name }))
        $parts = @()
        foreach ($k in $props) {
            $parts += (ConvertTo-PyJsonString $k) + ':' + (ConvertTo-CanonicalJson $Value.$k)
        }
        return '{' + ($parts -join ',') + '}'
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $parts = @()
        foreach ($item in $Value) { $parts += (ConvertTo-CanonicalJson $item) }
        return '[' + ($parts -join ',') + ']'
    }
    return (ConvertTo-PyJsonString ([string]$Value))
}

function Get-SealedStatus {
    param($Doc)
    if ($null -eq $Doc) { return $null }
    $integ = $Doc.PSObject.Properties['integrity']
    if (-not $integ -or $null -eq $integ.Value) { return $null }
    $sha = $integ.Value.PSObject.Properties['sha256']
    if (-not $sha -or -not $sha.Value) { return $null }
    $copy = [ordered]@{}
    foreach ($p in $Doc.PSObject.Properties) {
        if ($p.Name -ne 'integrity' -and $p.Name -ne 'signature') { $copy[$p.Name] = $p.Value }
    }
    $canon = ConvertTo-CanonicalJson $copy
    $bytes = [Text.Encoding]::UTF8.GetBytes($canon)
    $hash = [BitConverter]::ToString(
        [Security.Cryptography.SHA256]::Create().ComputeHash($bytes)
    ).Replace('-', '').ToLower()
    return ($hash -eq ([string]$sha.Value).ToLower())
}

function Get-LimitArg {
    param($Value, [int]$Default = 10)
    $n = $Default
    if ($null -ne $Value -and "$Value" -ne '') {
        try { $n = [int]$Value } catch { $n = $Default }
    }
    if ($n -lt 1) { $n = 1 }
    if ($n -gt $ROW_CAP) { $n = $ROW_CAP }
    return $n
}

function Get-BoolArg {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [bool]) { return $Value }
    $text = ([string]$Value).Trim().ToLower()
    if (@('true','1','yes') -contains $text) { return $true }
    if (@('false','0','no') -contains $text) { return $false }
    return 'invalid'
}

function Get-CountDict {
    param($Items, [scriptblock]$Key)
    $map = @{}
    foreach ($item in @($Items)) {
        $k = & $Key $item
        if ($null -eq $k -or "$k" -eq '') { $k = 'unknown' } else { $k = [string]$k }
        if ($map.ContainsKey($k)) { $map[$k] = [int]$map[$k] + 1 } else { $map[$k] = 1 }
    }
    $out = [ordered]@{}
    $map.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First $ROW_CAP |
        ForEach-Object { $out[$_.Key] = $_.Value }
    return $out
}

function Get-ObjField {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) {
            $v = $Obj[$Name]
            if ($v -is [System.Collections.IEnumerable] -and $v -isnot [string] -and
                $v -isnot [System.Collections.IDictionary] -and
                $v -isnot [System.Management.Automation.PSCustomObject]) {
                return ,$v
            }
            return $v
        }
        return $null
    }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($prop) {
        $v = $prop.Value
        if ($v -is [System.Collections.IEnumerable] -and $v -isnot [string] -and
            $v -isnot [System.Collections.IDictionary] -and
            $v -isnot [System.Management.Automation.PSCustomObject]) {
            return ,$v
        }
        return $v
    }
    return $null
}

function Get-FindingDigest {
    param($Finding)
    $out = [ordered]@{}
    foreach ($key in @('id','type','category','severity','score','title','detail','evidence','remediation','techniques','controls','requires_approval')) {
        $v = Get-ObjField $Finding $key
        if ($null -ne $v) { $out[$key] = $v }
    }
    return $out
}

function Invoke-PlasmaAssessment {
    param($ProbeArgs)
    $sev = [string](Get-ObjField $ProbeArgs 'severity')
    if ($sev -and ($SEVERITIES -notcontains $sev)) { return @{ error = "invalid severity: $sev" } }
    $focus = [string](Get-ObjField $ProbeArgs 'focus')
    if (-not $focus) { $focus = 'all' }
    if (@('all','risk','config','paths','remediation') -notcontains $focus) { return @{ error = "invalid focus: $focus" } }
    $art = Read-PlasmaArtifact 'assess/report.json'
    if (-not $art.exists) {
        return @{ configured = $false; note = 'no saved assessment report; run plasma assess report --apply' }
    }
    if ($art.error) { return @{ configured = $false; error = $art.error } }
    $doc = $art.doc
    if ($null -eq $doc -or $doc -isnot [System.Management.Automation.PSCustomObject]) {
        return @{ configured = $false; error = 'assessment report is not an object' }
    }
    $limit = Get-LimitArg (Get-ObjField $ProbeArgs 'limit') 10
    $findings = @((Get-ObjField $doc 'findings') | Where-Object { $null -ne $_ })
    $selected = @($findings)
    if ($sev) { $selected = @($selected | Where-Object { (Get-ObjField $_ 'severity') -eq $sev }) }
    if ($focus -eq 'config') {
        $selected = @($selected | Where-Object {
            $c = Get-ObjField $_ 'category'
            $ev = Get-ObjField $_ 'evidence'
            $hasPath = ($null -ne $ev -and $null -ne (Get-ObjField $ev 'path'))
            $c -eq 'config' -or (-not $c -and -not $hasPath)
        })
    } elseif ($focus -eq 'paths') {
        $selected = @($selected | Where-Object {
            $c = Get-ObjField $_ 'category'
            $ev = Get-ObjField $_ 'evidence'
            $c -eq 'attack_path' -or ($null -ne $ev -and $null -ne (Get-ObjField $ev 'path'))
        })
    } elseif ($focus -eq 'remediation') {
        $selected = @($selected | Where-Object { $null -ne (Get-ObjField $_ 'remediation') })
    }
    $remediation = @((Get-ObjField $doc 'remediation') | Where-Object { $null -ne $_ })
    if ($sev) { $remediation = @($remediation | Where-Object { (Get-ObjField $_ 'severity') -eq $sev }) }
    $digest = @()
    foreach ($f in @($selected | Select-Object -First $limit)) { $digest += (Get-FindingDigest $f) }
    return @{
        configured = $true
        integrity_valid = (Get-SealedStatus $doc)
        generated_at = (Get-ObjField $doc 'generated_at')
        host = (Get-ObjField $doc 'host')
        risk_score = (Get-ObjField $doc 'risk_score')
        grade = (Get-ObjField $doc 'grade')
        summary = if ($null -ne (Get-ObjField $doc 'summary')) { Get-ObjField $doc 'summary' } else { @{} }
        finding_count = $findings.Count
        matched_count = $selected.Count
        by_severity = (Get-CountDict $selected { param($x) Get-ObjField $x 'severity' })
        by_type = (Get-CountDict $selected { param($x) Get-ObjField $x 'type' })
        attack_paths = if ($null -ne (Get-ObjField $doc 'attack_paths')) { Get-ObjField $doc 'attack_paths' } else { @{} }
        inventory_summary = if ($null -ne (Get-ObjField $doc 'inventory_summary')) { Get-ObjField $doc 'inventory_summary' } else { @{} }
        active = if ($null -ne (Get-ObjField $doc 'active')) { Get-ObjField $doc 'active' } else { @{} }
        focus = $focus
        findings = @($digest)
        remediation = @($remediation | Select-Object -First $limit)
    }
}

function ConvertTo-ExposureFinding {
    param($Finding, [string]$Source)
    $ev = Get-ObjField $Finding 'evidence'
    if ($null -eq $ev) { $ev = $null }
    $score = 0.0
    try { $score = [double](Get-ObjField $Finding 'score') } catch { $score = 0.0 }
    if ($Source -eq 'assess') {
        $priority = [math]::Round([math]::Min(100.0, $score * 10.0), 1)
        $kev = [bool](Get-ObjField $ev 'exploit_known')
        $epss = 0.0; try { $epss = [double](Get-ObjField $ev 'epss') } catch {}
        $out = [ordered]@{
            id = (Get-ObjField $Finding 'id'); type = (Get-ObjField $Finding 'type')
            severity = (Get-ObjField $Finding 'severity'); score = $score
            priority = $priority; kev = $kev; epss = $epss; ransomware = $false
            cve = [string](Get-ObjField $ev 'cve')
            software = (Get-ObjField $ev 'software'); version = (Get-ObjField $ev 'version')
            fixed_version = (Get-ObjField $ev 'fixed_version')
            title = (Get-ObjField $Finding 'title'); detail = (Get-ObjField $Finding 'detail')
            remediation = (Get-ObjField $Finding 'remediation'); techniques = (Get-ObjField $Finding 'techniques')
        }
        return $out
    }
    $priority = 0.0; try { $priority = [math]::Round([double](Get-ObjField $Finding 'priority'), 1) } catch {}
    $epss = 0.0; try { $epss = [double](Get-ObjField $Finding 'epss') } catch {}
    $cve = [string](Get-ObjField $ev 'cve')
    if (-not $cve) { $cve = [string](Get-ObjField $Finding 'cve') }
    return [ordered]@{
        id = (Get-ObjField $Finding 'id'); type = (Get-ObjField $Finding 'type')
        severity = (Get-ObjField $Finding 'severity'); score = $score
        priority = $priority; kev = [bool](Get-ObjField $Finding 'kev')
        epss = $epss; ransomware = [bool](Get-ObjField $Finding 'ransomware')
        cve = $cve; software = (Get-ObjField $ev 'software')
        version = (Get-ObjField $ev 'version'); fixed_version = (Get-ObjField $ev 'fixed_version')
        title = (Get-ObjField $Finding 'title'); detail = (Get-ObjField $Finding 'detail')
        remediation = (Get-ObjField $Finding 'remediation'); techniques = (Get-ObjField $Finding 'techniques')
    }
}

function Get-ExposureDigest {
    param($Finding)
    $out = [ordered]@{}
    foreach ($key in @('id','severity','score','priority','kev','epss','ransomware','cve','software','version','fixed_version','title','detail','remediation','techniques')) {
        $v = Get-ObjField $Finding $key
        if ($null -ne $v -and "$v" -ne '') { $out[$key] = $v }
    }
    return $out
}

function Invoke-PlasmaExposure {
    param($ProbeArgs)
    $sev = [string](Get-ObjField $ProbeArgs 'severity')
    if ($sev -and ($SEVERITIES -notcontains $sev)) { return @{ error = "invalid severity: $sev" } }
    $kevFilter = Get-BoolArg (Get-ObjField $ProbeArgs 'kev')
    if ($kevFilter -is [string] -and $kevFilter -eq 'invalid') { return @{ error = 'kev must be true or false' } }
    $art = Read-PlasmaArtifact 'sbom/report.json'
    $source = 'sbom'
    if (-not $art.exists) {
        $art = Read-PlasmaArtifact 'assess/report.json'
        $source = 'assess'
        if (-not $art.exists) {
            return @{ configured = $false; note = 'no saved SBOM or assessment report; run plasma enterprise sbom --action scan --apply or plasma assess report --apply' }
        }
    }
    if ($art.error) { return @{ configured = $false; error = $art.error } }
    $doc = $art.doc
    if ($null -eq $doc -or $doc -isnot [System.Management.Automation.PSCustomObject]) {
        return @{ configured = $false; error = 'report is not an object' }
    }
    $limit = Get-LimitArg (Get-ObjField $ProbeArgs 'limit') 10
    $raw = @((Get-ObjField $doc 'findings') | Where-Object { $null -ne $_ })
    if ($source -eq 'assess') {
        $raw = @($raw | Where-Object {
            (Get-ObjField $_ 'type') -eq 'exposure' -or (Get-ObjField $_ 'category') -eq 'exposure'
        })
        $inv = Get-ObjField $doc 'inventory_summary'
        $components = 0
        if ($null -ne $inv) { try { $components = [int](Get-ObjField $inv 'software') } catch {} }
    } else {
        $components = 0; try { $components = [int](Get-ObjField $doc 'components') } catch {}
    }
    $findings = @()
    foreach ($item in $raw) { $findings += (ConvertTo-ExposureFinding $item $source) }
    $selected = @($findings)
    if ($sev) { $selected = @($selected | Where-Object { $_.severity -eq $sev }) }
    if ($null -ne $kevFilter) {
        $selected = @($selected | Where-Object { [bool]$_.kev -eq [bool]$kevFilter })
    }
    $sorted = @($selected | Sort-Object -Property @{Expression = { -1 * [double]$_.priority }}, @{Expression = { [string]$_.id }})
    $digest = @()
    foreach ($f in @($sorted | Select-Object -First $limit)) { $digest += (Get-ExposureDigest $f) }
    $top = 0.0
    foreach ($f in $findings) { if ([double]$f.priority -gt $top) { $top = [double]$f.priority } }
    $kevHits = 0
    foreach ($f in $findings) { if ([bool]$f.kev) { $kevHits++ } }
    return @{
        configured = $true; source = $source
        integrity_valid = (Get-SealedStatus $doc)
        generated_at = (Get-ObjField $doc 'generated_at')
        components = $components; finding_count = $findings.Count
        matched_count = $selected.Count
        severity = (Get-CountDict $findings { param($x) $x.severity })
        kev_hits = $kevHits; top_priority = [math]::Round($top, 1)
        findings = @($digest)
    }
}

function Invoke-PlasmaItdr {
    param($ProbeArgs)
    $sev = [string](Get-ObjField $ProbeArgs 'severity')
    if ($sev -and ($SEVERITIES -notcontains $sev)) { return @{ error = "invalid severity: $sev" } }
    $ft = [string](Get-ObjField $ProbeArgs 'finding_type')
    if ($ft -and ($ITDR_TYPES -notcontains $ft)) { return @{ error = "invalid finding_type: $ft" } }
    $art = Read-PlasmaArtifact 'itdr/report.json'
    if (-not $art.exists) {
        return @{ configured = $false; note = 'no saved ITDR report; run plasma enterprise itdr --action scan --apply' }
    }
    if ($art.error) { return @{ configured = $false; error = $art.error } }
    $doc = $art.doc
    if ($null -eq $doc -or $doc -isnot [System.Management.Automation.PSCustomObject]) {
        return @{ configured = $false; error = 'ITDR report is not an object' }
    }
    $limit = Get-LimitArg (Get-ObjField $ProbeArgs 'limit') 10
    $findings = @((Get-ObjField $doc 'findings') | Where-Object { $null -ne $_ })
    $selected = @($findings)
    if ($sev) { $selected = @($selected | Where-Object { (Get-ObjField $_ 'severity') -eq $sev }) }
    if ($ft) { $selected = @($selected | Where-Object { (Get-ObjField $_ 'type') -eq $ft }) }
    $needle = ([string](Get-ObjField $ProbeArgs 'user')).Trim().ToLower()
    if ($needle) {
        $selected = @($selected | Where-Object {
            $ev = Get-ObjField $_ 'evidence'
            $evText = if ($null -ne $ev) { ($ev | ConvertTo-Json -Compress -Depth 6) } else { '' }
            $hay = ([string](Get-ObjField $_ 'detail') + ' ' + [string](Get-ObjField $_ 'title') + ' ' + $evText).ToLower()
            $hay.Contains($needle)
        })
    }
    $plans = @((Get-ObjField $doc 'response_plans') | Where-Object { $null -ne $_ })
    $planCount = $plans.Count
    if ($sev -or $ft -or $needle) {
        $ids = @($selected | ForEach-Object { Get-ObjField $_ 'id' })
        $plans = @($plans | Where-Object {
            ($ids -contains (Get-ObjField $_ 'finding')) -or
            ($needle -and ([string](Get-ObjField $_ 'principal')).ToLower().Contains($needle))
        })
    }
    $graph = Get-ObjField $doc 'graph'
    $nodes = $null; $edges = $null
    if ($null -ne $graph) {
        $nodes = Get-ObjField $graph 'node_count'
        $edges = Get-ObjField $graph 'edge_count'
        if ($null -eq $nodes) { $n = Get-ObjField $graph 'nodes'; if ($null -ne $n) { $nodes = @($n).Count } }
        if ($null -eq $edges) { $e = Get-ObjField $graph 'edges'; if ($null -ne $e) { $edges = @($e).Count } }
    }
    $digest = @()
    foreach ($f in @($selected | Select-Object -First $limit)) { $digest += (Get-FindingDigest $f) }
    return @{
        configured = $true; integrity_valid = (Get-SealedStatus $doc)
        generated_at = (Get-ObjField $doc 'generated_at'); schema = (Get-ObjField $doc 'schema')
        finding_count = $findings.Count; matched_count = $selected.Count
        severity = if ($null -ne (Get-ObjField $doc 'severity')) { Get-ObjField $doc 'severity' } else { @{} }
        matched_severity = (Get-CountDict $selected { param($x) Get-ObjField $x 'severity' })
        by_type = (Get-CountDict $selected { param($x) Get-ObjField $x 'type' })
        privileged_paths = if ($null -ne (Get-ObjField $doc 'privileged_paths')) { Get-ObjField $doc 'privileged_paths' } else { 0 }
        response_plan_count = $planCount
        graph = @{ nodes = $nodes; edges = $edges }
        findings = @($digest)
        response_plans = @($plans | Select-Object -First $limit)
    }
}

function Read-FleetJobs {
    $dir = Get-RootArtifactPath 'jobs'
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return @() }
    $files = @(Get-ChildItem -LiteralPath $dir -Filter '*.json' -File -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -First 1000)
    $jobs = @()
    foreach ($file in $files) {
        try {
            $doc = [IO.File]::ReadAllText($file.FullName, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -ne $doc -and (Get-ObjField $doc 'id')) { $jobs += $doc }
        } catch {}
    }
    $sorted = @($jobs | Sort-Object -Property @{Expression = { $u = Get-ObjField $_ 'updated_at'; if (-not $u) { $u = Get-ObjField $_ 'created_at' }; [string]$u }}, @{Expression = { [string](Get-ObjField $_ 'id') }} -Descending)
    return $sorted
}

function Get-FleetJobDigest {
    param($Job)
    $command = Get-ObjField $Job 'command'
    if ($command -is [System.Collections.IEnumerable] -and $command -isnot [string]) {
        $parts = @(); foreach ($c in @($command | Select-Object -First 20)) { $parts += [string]$c }
        $command = $parts -join ' '
    } elseif ($null -ne $command) { $command = [string]$command }
    $targets = Get-ObjField $Job 'targets'
    if ($null -ne $targets -and $targets -is [System.Collections.IEnumerable] -and $targets -isnot [string]) {
        $targets = @($targets | Select-Object -First 20 | ForEach-Object { [string]$_ })
    }
    $tags = Get-ObjField $Job 'tags'
    if ($null -ne $tags -and $tags -is [System.Collections.IEnumerable] -and $tags -isnot [string]) {
        $tags = @($tags | Select-Object -First 10 | ForEach-Object { [string]$_ })
    }
    $out = [ordered]@{}
    foreach ($k in @('id','status','command','targets','tags','attempts','max_attempts','created_at','updated_at','next_run_at','lease_owner','lease_expires_at','last_error')) {
        $v = switch ($k) {
            'command' { $command }
            'targets' { $targets }
            'tags' { $tags }
            default { Get-ObjField $Job $k }
        }
        if ($null -ne $v) { $out[$k] = $v }
    }
    return $out
}

function Invoke-PlasmaQueue {
    param($ProbeArgs)
    $status = [string](Get-ObjField $ProbeArgs 'status')
    if ($status -and ($QUEUE_STATUSES -notcontains $status)) { return @{ error = "invalid status: $status" } }
    $limit = Get-LimitArg (Get-ObjField $ProbeArgs 'limit') 10
    $jobsDir = Get-RootArtifactPath 'jobs'
    $jobs = @(Read-FleetJobs)
    $fleetCounts = Get-CountDict $jobs { param($x) Get-ObjField $x 'status' }
    $fleetSelected = @($jobs | Where-Object { -not $status -or (Get-ObjField $_ 'status') -eq $status })
    $fleetDigest = @()
    foreach ($job in @($fleetSelected | Select-Object -First $limit)) { $fleetDigest += (Get-FleetJobDigest $job) }
    $haArt = Read-PlasmaArtifact 'state/ha-status.json'
    $haDoc = $haArt.doc
    $haSource = 'snapshot'
    if (-not $haArt.exists) {
        $dbPath = Get-RootArtifactPath 'state/ha.db'
        if (Test-Path -LiteralPath $dbPath -PathType Leaf) { $haSource = 'snapshot-missing' }
    }
    if ($haArt.error -and $haArt.error -ne 'missing') { $haSource = 'error' }
    $haJobs = @()
    if ($null -ne $haDoc) { $haJobs = @((Get-ObjField $haDoc 'jobs') | Where-Object { $null -ne $_ }) }
    $haCounts = $null
    if ($null -ne $haDoc) { $haCounts = Get-ObjField $haDoc 'by_status' }
    if ($null -eq $haCounts -or $haCounts -isnot [System.Management.Automation.PSCustomObject]) {
        $haCounts = Get-CountDict $haJobs { param($x) Get-ObjField $x 'status' }
    }
    $haSelected = @($haJobs | Where-Object { -not $status -or (Get-ObjField $_ 'status') -eq $status })
    $leases = @()
    if ($null -ne $haDoc) { $leases = @((Get-ObjField $haDoc 'leases') | Where-Object { $null -ne $_ }) }
    $combined = @{}
    foreach ($e in $fleetCounts.GetEnumerator()) { $combined[$e.Key] = [int]$e.Value }
    if ($haCounts -is [System.Collections.IDictionary]) {
        foreach ($e in $haCounts.GetEnumerator()) { if ($combined.ContainsKey($e.Key)) { $combined[$e.Key] += [int]$e.Value } else { $combined[$e.Key] = [int]$e.Value } }
    } elseif ($haCounts -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $haCounts.PSObject.Properties) { if ($combined.ContainsKey($p.Name)) { $combined[$p.Name] += [int]$p.Value } else { $combined[$p.Name] = [int]$p.Value } }
    }
    $combinedOrdered = [ordered]@{}
    $combined.GetEnumerator() | Sort-Object -Property Value -Descending | ForEach-Object { $combinedOrdered[$_.Key] = $_.Value }
    $haTotal = 0; if ($null -ne $haDoc) { try { $haTotal = [int](Get-ObjField $haDoc 'total') } catch {} }
    $haConfigured = ($null -ne $haDoc) -or (Test-Path -LiteralPath (Get-RootArtifactPath 'state/ha.db') -PathType Leaf)
    $configured = (Test-Path -LiteralPath $jobsDir -PathType Container) -or $haConfigured
    $haObj = @{
        available = ($null -ne $haDoc); source = $haSource
        updated_at = if ($null -ne $haDoc) { Get-ObjField $haDoc 'updated_at' } else { $null }
        total = $haTotal; by_status = $haCounts; matched = $haSelected.Count
        jobs = @($haSelected | Select-Object -First $limit)
        lease_count = if ($null -ne $haDoc) { [int](Get-ObjField $haDoc 'lease_count') } else { 0 }
        leases = @($leases | Select-Object -First $limit)
    }
    if ($haArt.error -and $haArt.error -ne 'missing' -and $null -eq $haDoc) { $haObj['error'] = $haArt.error }
    $result = @{
        configured = $configured; status_filter = if ($status) { $status } else { 'all' }
        total = $jobs.Count + $haTotal; by_status = $combinedOrdered
        fleetjobs = @{
            configured = (Test-Path -LiteralPath $jobsDir -PathType Container)
            total = $jobs.Count; by_status = $fleetCounts
            matched = $fleetSelected.Count; jobs = @($fleetDigest)
        }
        ha = $haObj
    }
    if (-not $configured) { $result['note'] = 'no fleet jobs or HA queue state; run a fleetjob or plasma enterprise ha --action init' }
    return $result
}

function Get-PlaybookDigest {
    param($Run)
    $steps = @((Get-ObjField $Run 'steps') | Where-Object { $null -ne $_ })
    $notifications = @((Get-ObjField $Run 'notifications') | Where-Object { $null -ne $_ })
    $errors = 0
    foreach ($s in $steps) { if ((Get-ObjField $s 'status') -eq 'error') { $errors++ } }
    $out = [ordered]@{}
    foreach ($k in @('id','playbook','mode','status','started_at','finished_at','paused_at','failed_at')) {
        $v = Get-ObjField $Run $k
        if ($null -ne $v) { $out[$k] = $v }
    }
    $out['step_count'] = $steps.Count
    $out['step_errors'] = $errors
    $out['notification_count'] = $notifications.Count
    $err = Get-ObjField $Run 'error'
    if ($null -ne $err) { $out['error'] = $err }
    return $out
}

function Invoke-PlasmaPlaybooks {
    param($ProbeArgs)
    $status = [string](Get-ObjField $ProbeArgs 'status')
    if ($status -and ($PLAYBOOK_STATUSES -notcontains $status)) { return @{ error = "invalid status: $status" } }
    $limit = Get-LimitArg (Get-ObjField $ProbeArgs 'limit') 10
    $art = Read-PlasmaArtifact 'playflow/runs.json'
    if (-not $art.exists) {
        return @{ configured = $false; note = 'no playbook runs recorded; built-ins: exposure-patch, phishing-triage'; builtins = @('exposure-patch','phishing-triage'); total = 0; by_status = @{}; awaiting_approval = @(); runs = @() }
    }
    if ($art.error) { return @{ configured = $false; error = $art.error } }
    $doc = $art.doc
    if ($null -eq $doc -or $doc -isnot [System.Management.Automation.PSCustomObject]) {
        return @{ configured = $false; error = 'playflow runs file is not an object' }
    }
    $runs = @((Get-ObjField $doc 'runs') | Where-Object { $null -ne $_ })
    $summaries = @(); foreach ($r in $runs) { $summaries += (Get-PlaybookDigest $r) }
    $rev = @(); for ($i = $summaries.Count - 1; $i -ge 0; $i--) { $rev += $summaries[$i] }
    $awaiting = @($rev | Where-Object { $_.status -eq 'awaiting_approval' })
    $selected = @($rev | Where-Object { -not $status -or $_.status -eq $status })
    return @{
        configured = $true; total = $summaries.Count
        by_status = (Get-CountDict $summaries { param($x) $x.status })
        awaiting_count = $awaiting.Count
        awaiting_approval = @($awaiting | Select-Object -First $limit)
        matched_count = $selected.Count
        runs = @($selected | Select-Object -First $limit)
        builtins = @('exposure-patch','phishing-triage')
    }
}

function Invoke-PlasmaSupply {
    $attArt = Read-PlasmaArtifact 'supply/attestation.json'
    $bomArt = Read-PlasmaArtifact 'supply/sbom.json'
    $attestation = @{ present = $false }
    $sbom = @{ present = $false }
    if ($attArt.exists -and $null -ne $attArt.doc) {
        $doc = $attArt.doc
        $stmt = if ($null -ne (Get-ObjField $doc 'attestation')) { Get-ObjField $doc 'attestation' } else { $doc }
        if ($null -ne $stmt -and $stmt -is [System.Management.Automation.PSCustomObject]) {
            $integrity = Get-SealedStatus $stmt
            if ($null -eq $integrity -and $stmt -ne $doc) { $integrity = Get-SealedStatus $doc }
            $subjects = @((Get-ObjField $stmt 'subject') | Where-Object { $null -ne $_ })
            $predicate = Get-ObjField $stmt 'predicate'
            $runDetails = if ($null -ne $predicate) { Get-ObjField $predicate 'runDetails' } else { $null }
            $builder = if ($null -ne $runDetails) { Get-ObjField $runDetails 'builder' } else { $null }
            $metadata = if ($null -ne $runDetails) { Get-ObjField $runDetails 'metadata' } else { $null }
            $subjList = @()
            foreach ($s in @($subjects | Select-Object -First 10)) {
                $dig = Get-ObjField $s 'digest'
                $subjList += @{ name = (Get-ObjField $s 'name'); sha256 = if ($null -ne $dig) { Get-ObjField $dig 'sha256' } else { $null } }
            }
            $signed = ([bool](Get-ObjField $stmt 'signature')) -or ([bool](Get-ObjField $doc 'signature'))
            $attestation = @{
                present = $true; integrity_valid = $integrity; signed = $signed
                statement_type = (Get-ObjField $stmt '_type')
                predicate_type = (Get-ObjField $stmt 'predicateType')
                subject_count = $subjects.Count; subjects = @($subjList)
                builder = if ($null -ne $builder) { Get-ObjField $builder 'id' } else { $null }
                invocation_id = if ($null -ne $metadata) { Get-ObjField $metadata 'invocationId' } else { $null }
                finished_on = if ($null -ne $metadata) { Get-ObjField $metadata 'finishedOn' } else { $null }
            }
        }
    }
    if ($attArt.error -and $attArt.error -ne 'missing' -and -not $attestation.present) { $attestation['error'] = $attArt.error }
    if ($bomArt.exists -and $null -ne $bomArt.doc) {
        $doc = $bomArt.doc
        $source = if ($null -ne (Get-ObjField $doc 'sbom')) { Get-ObjField $doc 'sbom' } else { $doc }
        if ($null -ne $source -and $source -is [System.Management.Automation.PSCustomObject]) {
            $components = @((Get-ObjField $source 'components') | Where-Object { $null -ne $_ })
            $metadata = Get-ObjField $source 'metadata'
            $component = if ($null -ne $metadata) { Get-ObjField $metadata 'component' } else { $null }
            $compList = @()
            foreach ($c in @($components | Select-Object -First 10)) {
                $compList += @{ name = (Get-ObjField $c 'name'); version = (Get-ObjField $c 'version'); publisher = (Get-ObjField $c 'publisher') }
            }
            $sbom = @{
                present = $true; bom_format = (Get-ObjField $source 'bomFormat')
                spec_version = (Get-ObjField $source 'specVersion')
                name = if ($null -ne $component) { Get-ObjField $component 'name' } else { $null }
                version = if ($null -ne $component) { Get-ObjField $component 'version' } else { $null }
                component_count = $components.Count; components = @($compList)
            }
        }
    }
    if ($bomArt.error -and $bomArt.error -ne 'missing' -and -not $sbom.present) { $sbom['error'] = $bomArt.error }
    $configured = [bool]$attestation.present -or [bool]$sbom.present
    $result = @{ configured = $configured; attestation = $attestation; sbom = $sbom }
    if (-not $configured) { $result['note'] = 'no supply-chain artifacts; run plasma enterprise supply --action attest ... --apply or --action sbom ... --apply' }
    return $result
}

function Get-TenantUsage {
    param([string]$TenantId)
    $scope = Join-Path (Join-Path (Resolve-PlasmaRoot) 'tenants') $TenantId
    if (-not (Test-Path -LiteralPath $scope -PathType Container)) { return @{ bytes = 0; events = 0 } }
    $files = @(Get-ChildItem -LiteralPath $scope -Recurse -File -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -First 2000)
    [int64]$total = 0; [int64]$events = 0
    foreach ($f in $files) {
        $total += [int64]$f.Length
        if ($f.Name -ieq 'events.jsonl' -or $f.Name -ieq 'ledger.jsonl') {
            try {
                foreach ($line in [IO.File]::ReadLines($f.FullName)) { $events++ }
            } catch {}
        }
    }
    return @{ bytes = $total; events = $events }
}

function Invoke-PlasmaTenants {
    param($ProbeArgs)
    $status = [string](Get-ObjField $ProbeArgs 'status')
    if ($status -and @('active','suspended') -notcontains $status) { return @{ error = "invalid status: $status" } }
    $limit = Get-LimitArg (Get-ObjField $ProbeArgs 'limit') 25
    $art = Read-PlasmaArtifact 'tenants/registry.json'
    if (-not $art.exists) {
        return @{ configured = $false; note = 'no tenant registry; run plasma enterprise tenant --action create --name TENANT'; tenants = @(); total = 0; by_status = @{}; over_quota_count = 0 }
    }
    if ($art.error) { return @{ configured = $false; error = $art.error } }
    $doc = $art.doc
    $registry = if ($null -ne $doc) { Get-ObjField $doc 'tenants' } else { $null }
    if ($null -eq $registry -or $registry -isnot [System.Management.Automation.PSCustomObject]) {
        return @{ configured = $false; error = 'tenant registry has no tenants object' }
    }
    $items = @()
    foreach ($prop in @($registry.PSObject.Properties | Sort-Object Name)) {
        $t = $prop.Value
        $key = $prop.Name
        $quota = Get-ObjField $t 'quota'
        $maxBytes = 0; $maxEvents = 0
        if ($null -ne $quota) {
            try { $maxBytes = [int64](Get-ObjField $quota 'max_bytes') } catch {}
            try { $maxEvents = [int64](Get-ObjField $quota 'max_events') } catch {}
        }
        $tokens = @((Get-ObjField $t 'tokens') | Where-Object { $null -ne $_ })
        $tid = [string](Get-ObjField $t 'id'); if (-not $tid) { $tid = [string]$key }
        $use = Get-TenantUsage $tid
        $over = (($maxBytes -gt 0 -and [int64]$use.bytes -gt $maxBytes) -or ($maxEvents -gt 0 -and [int64]$use.events -gt $maxEvents))
        $items += @{
            id = $tid; name = (Get-ObjField $t 'name'); plan = (Get-ObjField $t 'plan')
            status = (Get-ObjField $t 'status'); created_at = (Get-ObjField $t 'created_at')
            quota = @{ max_bytes = $maxBytes; max_events = $maxEvents }
            token_count = $tokens.Count; bytes = $use.bytes; events = $use.events; over_quota = $over
        }
    }
    $selected = @($items | Where-Object { -not $status -or $_.status -eq $status })
    $overCount = @($items | Where-Object { [bool]$_.over_quota }).Count
    return @{
        configured = $true; total = $items.Count
        by_status = (Get-CountDict $items { param($x) $x.status })
        over_quota_count = $overCount; matched_count = $selected.Count
        tenants = @($selected | Select-Object -First $limit)
    }
}

function Get-EnterpriseSealedDetail {
    param([string]$Rel, [scriptblock]$Fields)
    $exists = Test-Path -LiteralPath (Get-RootArtifactPath $Rel) -PathType Leaf
    $detail = [ordered]@{ configured = $exists }
    $art = Read-PlasmaArtifact $Rel
    if ($null -ne $art.doc -and $art.doc -is [System.Management.Automation.PSCustomObject]) {
        $extra = & $Fields $art.doc
        if ($null -ne $extra) { foreach ($k in $extra.Keys) { $detail[$k] = $extra[$k] } }
        $detail['integrity_valid'] = Get-SealedStatus $art.doc
    } elseif ($art.error -and $art.error -ne 'missing') { $detail['error'] = $art.error }
    return $detail
}

function Invoke-PlasmaEnterprise {
    param($ProbeArgs)
    $module = [string](Get-ObjField $ProbeArgs 'module')
    if ($module -and ($ENTERPRISE_MODULES -notcontains $module)) { return @{ error = "invalid module: $module" } }
    $root = Resolve-PlasmaRoot
    $modules = [ordered]@{}
    $modules['assess'] = Get-EnterpriseSealedDetail 'assess/report.json' {
        param($d)
        [ordered]@{ risk_score = (Get-ObjField $d 'risk_score'); grade = (Get-ObjField $d 'grade'); finding_count = @((Get-ObjField $d 'findings') | Where-Object { $null -ne $_ }).Count; host = (Get-ObjField $d 'host') }
    }
    $modules['itdr'] = Get-EnterpriseSealedDetail 'itdr/report.json' {
        param($d)
        $fc = Get-ObjField $d 'finding_count'
        if ($null -eq $fc) { $fc = @((Get-ObjField $d 'findings') | Where-Object { $null -ne $_ }).Count }
        $pp = Get-ObjField $d 'privileged_paths'; if ($null -eq $pp) { $pp = 0 }
        [ordered]@{ finding_count = $fc; privileged_paths = $pp }
    }
    $modules['sbom'] = Get-EnterpriseSealedDetail 'sbom/report.json' {
        param($d)
        $c = Get-ObjField $d 'count'
        if ($null -eq $c) { $c = @((Get-ObjField $d 'findings') | Where-Object { $null -ne $_ }).Count }
        $k = Get-ObjField $d 'kev_hits'; if ($null -eq $k) { $k = 0 }
        [ordered]@{ count = $c; kev_hits = $k; top_priority = (Get-ObjField $d 'top_priority') }
    }
    $rbacArt = Read-PlasmaArtifact 'rbac.json'
    $rbacDetail = [ordered]@{ configured = [bool]$rbacArt.exists }
    if ($null -ne $rbacArt.doc) {
        $users = Get-ObjField $rbacArt.doc 'users'
        $uCount = 0; $disabled = 0
        if ($null -ne $users -and $users -is [System.Management.Automation.PSCustomObject]) {
            foreach ($p in $users.PSObject.Properties) { $uCount++; if ([bool](Get-ObjField $p.Value 'disabled')) { $disabled++ } }
        }
        $sso = Get-ObjField $rbacArt.doc 'sso'
        $bg = Get-ObjField $rbacArt.doc 'break_glass'
        $rbacDetail['users'] = $uCount; $rbacDetail['disabled'] = $disabled
        $rbacDetail['sso_enabled'] = ($null -ne $sso -and [bool](Get-ObjField $sso 'enabled'))
        $rbacDetail['break_glass'] = ($null -ne $bg -and [bool](Get-ObjField $bg 'enabled'))
    } elseif ($rbacArt.error -and $rbacArt.error -ne 'missing') { $rbacDetail['error'] = $rbacArt.error }
    $modules['rbac'] = $rbacDetail

    $polArt = Read-PlasmaArtifact 'policies/active.json'
    $polDetail = [ordered]@{ configured = [bool]$polArt.exists }
    if ($null -ne $polArt.doc -and $polArt.doc -is [System.Management.Automation.PSCustomObject]) {
        $polDetail['keys'] = @($polArt.doc.PSObject.Properties).Count
        $hist = Get-RootArtifactPath 'policies/history'
        if (Test-Path -LiteralPath $hist -PathType Container) {
            $polDetail['history'] = @(Get-ChildItem -LiteralPath $hist -Filter 'active-*.json' -File -ErrorAction SilentlyContinue | Select-Object -First 100).Count
        }
    } elseif ($polArt.error -and $polArt.error -ne 'missing') { $polDetail['error'] = $polArt.error }
    $modules['policy'] = $polDetail

    $connArt = Read-PlasmaArtifact 'connectors.json'
    $connDetail = [ordered]@{ configured = [bool]$connArt.exists }
    if ($null -ne $connArt.doc) {
        $conns = @((Get-ObjField $connArt.doc 'connectors') | Where-Object { $null -ne $_ })
        $connDetail['count'] = $conns.Count
    } elseif ($connArt.error -and $connArt.error -ne 'missing') { $connDetail['error'] = $connArt.error }
    $modules['connectors'] = $connDetail

    $jobs = @(Read-FleetJobs)
    $modules['fleetjobs'] = [ordered]@{ configured = (Test-Path -LiteralPath (Get-RootArtifactPath 'jobs') -PathType Container); total = $jobs.Count; by_status = (Get-CountDict $jobs { param($x) Get-ObjField $x 'status' }) }

    $intelArt = Read-PlasmaArtifact 'intel/indicators.json'
    $intelDetail = [ordered]@{ configured = [bool]$intelArt.exists }
    if ($null -ne $intelArt.doc) {
        $inds = @((Get-ObjField $intelArt.doc 'indicators') | Where-Object { $null -ne $_ })
        $intelDetail['count'] = $inds.Count
        $intelDetail['signed'] = [bool](Get-ObjField $intelArt.doc 'signature')
    } elseif ($intelArt.error -and $intelArt.error -ne 'missing') { $intelDetail['error'] = $intelArt.error }
    $modules['intel'] = $intelDetail

    $worm = Get-RootArtifactPath 'worm'
    $chain = Join-Path $worm 'chain.jsonl'
    $rows = 0
    if (Test-Path -LiteralPath $chain -PathType Leaf) {
        try { foreach ($line in [IO.File]::ReadLines($chain)) { $rows++; if ($rows -ge 5000) { break } } } catch {}
    }
    $holds = 0
    $holdArt = Read-PlasmaArtifact 'worm/legalhold.json'
    if ($null -ne $holdArt.doc) { $holds = @((Get-ObjField $holdArt.doc 'holds') | Where-Object { $null -ne $_ }).Count }
    $modules['compliance'] = [ordered]@{ configured = (Test-Path -LiteralPath $worm -PathType Container); chain_rows = $rows; legal_holds = $holds }

    $k8sArt = Read-PlasmaArtifact 'k8s-policy.json'
    $k8sDetail = [ordered]@{ configured = [bool]$k8sArt.exists }
    if ($null -ne $k8sArt.doc -and $k8sArt.doc -is [System.Management.Automation.PSCustomObject]) {
        $enf = Get-ObjField $k8sArt.doc 'enforce'
        if ($null -eq $enf) { $enf = $true }
        $k8sDetail['enforce'] = [bool]$enf
    } elseif ($k8sArt.error -and $k8sArt.error -ne 'missing') { $k8sDetail['error'] = $k8sArt.error }
    $modules['k8s'] = $k8sDetail

    $keyEnv = [bool]($env:PLASMA_STATE_KEY -or $env:PLASMA_STATE_KEY_FILE)
    $fips = @('1','true','yes') -contains ([string]$env:PLASMA_FIPS_MODE).ToLower()
    $modules['crypto'] = [ordered]@{ configured = $keyEnv; algorithm = 'AES-256-GCM'; fips_mode = $fips }

    $haArt = Read-PlasmaArtifact 'state/ha-status.json'
    $haDb = Test-Path -LiteralPath (Get-RootArtifactPath 'state/ha.db') -PathType Leaf
    $haDetail = [ordered]@{ configured = ([bool]$haArt.exists -or $haDb); snapshot_present = ($null -ne $haArt.doc) }
    if ($null -ne $haArt.doc) {
        $ht = 0; try { $ht = [int](Get-ObjField $haArt.doc 'total') } catch {}
        $haDetail['total'] = $ht
        $hbs = Get-ObjField $haArt.doc 'by_status'
        $haDetail['by_status'] = if ($null -ne $hbs) { $hbs } else { @{} }
    } elseif ($haArt.error -and $haArt.error -ne 'missing') { $haDetail['error'] = $haArt.error }
    $modules['ha'] = $haDetail

    $runsArt = Read-PlasmaArtifact 'playflow/runs.json'
    $runsDetail = [ordered]@{ configured = [bool]$runsArt.exists }
    if ($null -ne $runsArt.doc) {
        $runs = @((Get-ObjField $runsArt.doc 'runs') | Where-Object { $null -ne $_ })
        $runsDetail['runs'] = $runs.Count
        $runsDetail['awaiting_approval'] = @($runs | Where-Object { (Get-ObjField $_ 'status') -eq 'awaiting_approval' }).Count
    } elseif ($runsArt.error -and $runsArt.error -ne 'missing') { $runsDetail['error'] = $runsArt.error }
    $modules['playflow'] = $runsDetail

    $modules['ecosystem'] = Get-EnterpriseSealedDetail 'ecosystem/catalog.json' {
        param($d)
        [ordered]@{ packages = @((Get-ObjField $d 'packages') | Where-Object { $null -ne $_ }).Count; signed = [bool](Get-ObjField $d 'signature') }
    }

    $tenArt = Read-PlasmaArtifact 'tenants/registry.json'
    $tenDetail = [ordered]@{ configured = [bool]$tenArt.exists }
    if ($null -ne $tenArt.doc) {
        $reg = Get-ObjField $tenArt.doc 'tenants'
        if ($null -ne $reg -and $reg -is [System.Management.Automation.PSCustomObject]) {
            $props = @($reg.PSObject.Properties)
            $tenDetail['count'] = $props.Count
            $tenDetail['by_status'] = Get-CountDict $props { param($x) Get-ObjField $x.Value 'status' }
        }
    } elseif ($tenArt.error -and $tenArt.error -ne 'missing') { $tenDetail['error'] = $tenArt.error }
    $modules['tenants'] = $tenDetail

    $attExists = Test-Path -LiteralPath (Get-RootArtifactPath 'supply/attestation.json') -PathType Leaf
    $bomExists = Test-Path -LiteralPath (Get-RootArtifactPath 'supply/sbom.json') -PathType Leaf
    $supDetail = [ordered]@{ configured = ($attExists -or $bomExists); attestation = $attExists; sbom = $bomExists }
    if ($attExists) {
        $sa = Read-PlasmaArtifact 'supply/attestation.json'
        if ($null -ne $sa.doc) {
            $stmt = if ($null -ne (Get-ObjField $sa.doc 'attestation')) { Get-ObjField $sa.doc 'attestation' } else { $sa.doc }
            if ($null -ne $stmt) {
                $supDetail['subject_count'] = @((Get-ObjField $stmt 'subject') | Where-Object { $null -ne $_ }).Count
                $supDetail['signed'] = ([bool](Get-ObjField $stmt 'signature')) -or ([bool](Get-ObjField $sa.doc 'signature'))
            }
        }
    }
    $modules['supply'] = $supDetail

    $selected = [ordered]@{}
    if ($module) { $selected[$module] = $modules[$module] } else { $selected = $modules }
    $configuredCount = 0
    foreach ($k in $modules.Keys) { if ([bool]$modules[$k].configured) { $configuredCount++ } }
    $result = @{
        configured = if ($module) { [bool]$modules[$module].configured } else { $configuredCount -gt 0 }
        module = if ($module) { $module } else { 'all' }
        root = $root; module_count = $configuredCount; modules = $selected
    }
    if (-not $result.configured) { $result['note'] = 'no enterprise state found under root; configure a module or run plasma enterprise status --root ROOT' }
    return $result
}


function Invoke-Probe {
    param([string]$Name, $ProbeArgs)

    if (@('plasma_assessment','plasma_exposure','plasma_itdr','plasma_queue','plasma_playbooks','plasma_supply','plasma_tenants','plasma_enterprise') -contains $Name) {
        switch ($Name) {
            'plasma_assessment' { return (Invoke-PlasmaAssessment $ProbeArgs) }
            'plasma_exposure'   { return (Invoke-PlasmaExposure $ProbeArgs) }
            'plasma_itdr'       { return (Invoke-PlasmaItdr $ProbeArgs) }
            'plasma_queue'      { return (Invoke-PlasmaQueue $ProbeArgs) }
            'plasma_playbooks'  { return (Invoke-PlasmaPlaybooks $ProbeArgs) }
            'plasma_supply'     { return (Invoke-PlasmaSupply) }
            'plasma_tenants'    { return (Invoke-PlasmaTenants $ProbeArgs) }
            'plasma_enterprise' { return (Invoke-PlasmaEnterprise $ProbeArgs) }
        }
    }

    $read = Read-Events
    if ($read.error) { return @{ error = $read.error } }
    $rows = @($read.rows)

    switch ($Name) {
        'plasma_overview' {
            $alerts = @($rows | Where-Object { $_.kind -eq 'alert' })
            return @{
                events = $rows.Count
                alerts = $alerts.Count
                killed = @($alerts | Where-Object { $_.action -eq 'killed' }).Count
                by_kind = @(Get-CountMap $rows { param($r) $r.kind })
                by_severity = @(Get-CountMap $rows { param($r) $r.severity })
                by_host = @(Get-CountMap $rows { param($r) $r.host })
                by_source = @(Get-CountMap $rows { param($r) $r.source })
                techniques = @(Get-CountMap @($rows | Where-Object { $_.technique }) { param($r) $r.technique })
                coverage_pct = if ($script:Validation.parsed + $script:Validation.failed -gt 0) {
                    [math]::Round(100.0 * $script:Validation.parsed / ($script:Validation.parsed + $script:Validation.failed), 2) } else { 0 }
            }
        }
        'plasma_recent' {
            if ($ProbeArgs.host) { $rows = @($rows | Where-Object { Match-Text $_.host $ProbeArgs.host }) }
            $ordered = @(Sort-Newest $rows)
            $limit = if ($ProbeArgs.limit) { [math]::Min([math]::Max([int]$ProbeArgs.limit, 1), $ROW_CAP) } else { 10 }
            return @{ returned = [math]::Min($limit, $ordered.Count); events = @(Get-Capped ($ordered | Select-Object -First $limit)) }
        }
        'plasma_alerts' {
            $a = @($rows | Where-Object { $_.kind -eq 'alert' })
            if ($ProbeArgs.severity) { $a = @($a | Where-Object { $_.severity -eq $ProbeArgs.severity }) }
            if ($ProbeArgs.technique) { $a = @($a | Where-Object { Match-Text $_.technique $ProbeArgs.technique }) }
            return @{
                count = $a.Count
                by_technique = @(Get-CountMap $a { param($r) $r.technique })
                by_severity = @(Get-CountMap $a { param($r) $r.severity })
                by_action = @(Get-CountMap $a { param($r) $r.action })
                alerts = @(Get-Capped (Sort-Newest $a))
            }
        }
        'plasma_processes' {
            $p = @($rows | Where-Object { $_.kind -in @('process','image_load') })
            if ($ProbeArgs.host) { $p = @($p | Where-Object { Match-Text $_.host $ProbeArgs.host }) }
            if ($ProbeArgs.process) { $p = @($p | Where-Object { Match-Text $_.process $ProbeArgs.process }) }
            if ($ProbeArgs.user) { $p = @($p | Where-Object { Match-Text $_.user $ProbeArgs.user }) }
            return @{
                count = $p.Count
                by_process = @(Get-CountMap $p { param($r) $r.process })
                by_technique = @(Get-CountMap $p { param($r) $r.technique })
                events = @(Get-Capped (Sort-Newest $p))
            }
        }
        'plasma_network' {
            $n = @($rows | Where-Object { $_.kind -eq 'network' })
            if ($ProbeArgs.dest_ip) { $n = @($n | Where-Object { Match-Text $_.dest_ip $ProbeArgs.dest_ip }) }
            if ($ProbeArgs.dest_port) { $n = @($n | Where-Object { [int]$_.dest_port -eq [int]$ProbeArgs.dest_port }) }
            return @{
                count = $n.Count
                by_destination = @(Get-CountMap $n { param($r) "$($r.dest_ip):$($r.dest_port)" })
                by_process = @(Get-CountMap $n { param($r) $r.process })
                connections = @(Get-Capped (Sort-Newest $n))
            }
        }
        'plasma_dns' {
            $d = @($rows | Where-Object { $_.kind -eq 'dns' })
            if ($ProbeArgs.query) { $d = @($d | Where-Object { Match-Text $_.dns_query $ProbeArgs.query }) }
            return @{
                count = $d.Count
                by_query = @(Get-CountMap $d { param($r) $r.dns_query })
                lookups = @(Get-Capped (Sort-Newest $d))
            }
        }
        'plasma_persistence' {
            $h = @($rows | Where-Object {
                $_.kind -eq 'registry' -or ($_.kind -eq 'file' -and $_.technique) -or
                ($_.technique -and $_.technique -match '^T(154|1053)')
            })
            return @{
                count = $h.Count
                by_technique = @(Get-CountMap $h { param($r) $r.technique })
                by_artifact = @(Get-CountMap $h { param($r) if ($r.registry_path) { 'registry' } else { 'file' } })
                events = @(Get-Capped (Sort-Newest $h))
            }
        }
        'plasma_search' {
            if (-not $ProbeArgs.text) { return @{ error = 'text is required' } }
            $text = $ProbeArgs.text
            $h = @($rows | Where-Object {
                (Match-Text $_.cmdline $text) -or (Match-Text $_.description $text) -or
                (Match-Text $_.file_path $text) -or (Match-Text $_.file_hash $text) -or
                (Match-Text $_.registry_path $text) -or
                (Match-Text $_.dns_query $text) -or (Match-Text $_.user $text) -or
                (Match-Text $_.process $text) -or (Match-Text $_.image $text) -or
                (Match-Text $_.technique $text) -or (Match-Text $_.alert_id $text)
            })
            return @{ count = $h.Count; query = $text; events = @(Get-Capped (Sort-Newest $h)) }
        }
        'plasma_graph_overview' {
            $nodeKinds = @('host','process','parent','user','ip','dns','file','registry','technique')
            $nodes = [ordered]@{}
            foreach ($k in $nodeKinds) {
                $vals = @($rows | ForEach-Object { Get-EntityValue $_ $k } | Where-Object { $_ })
                $unique = @($vals | Sort-Object -Unique)
                $nodes[$k] = @{ count = $unique.Count; top = @($unique | Select-Object -First 10) }
            }
            $edgeTypes = [ordered]@{}
            foreach ($r in $rows) {
                if ($r.process -and $r.host) { $edgeTypes['runs_on'] = 1 + $(if ($edgeTypes.Contains('runs_on')) { $edgeTypes['runs_on'] } else { 0 }) }
                if ($r.process -and $r.parent) { $edgeTypes['spawned_by'] = 1 + $(if ($edgeTypes.Contains('spawned_by')) { $edgeTypes['spawned_by'] } else { 0 }) }
                if ($r.dest_ip) { $edgeTypes['connects_to'] = 1 + $(if ($edgeTypes.Contains('connects_to')) { $edgeTypes['connects_to'] } else { 0 }) }
                if ($r.dns_query) { $edgeTypes['resolves'] = 1 + $(if ($edgeTypes.Contains('resolves')) { $edgeTypes['resolves'] } else { 0 }) }
                if ($r.file_path) { $edgeTypes['writes_file'] = 1 + $(if ($edgeTypes.Contains('writes_file')) { $edgeTypes['writes_file'] } else { 0 }) }
                if ($r.registry_path) { $edgeTypes['writes_registry'] = 1 + $(if ($edgeTypes.Contains('writes_registry')) { $edgeTypes['writes_registry'] } else { 0 }) }
                if ($r.technique) { $edgeTypes['exhibits'] = 1 + $(if ($edgeTypes.Contains('exhibits')) { $edgeTypes['exhibits'] } else { 0 }) }
            }
            return @{ events = $rows.Count; nodes = $nodes; edges = $edgeTypes; disjoint = @() }
        }
        'plasma_graph_neighbors' {
            if (-not $ProbeArgs.node) { return @{ error = 'node is required' } }
            $needle = [string]$ProbeArgs.node
            $nodeKinds = @('host','process','parent','user','ip','dns','file','registry','technique')
            $hits = @($rows | Where-Object {
                $hit = $false
                foreach ($k in $nodeKinds) { if (Match-Text (Get-EntityValue $_ $k) $needle) { $hit = $true } }
                $hit
            })
            if ($hits.Count -eq 0) { return @{ node = $needle; found = $false; neighbors = @{} } }
            $neighbors = [ordered]@{}
            foreach ($k in $nodeKinds) {
                $vals = @($hits | ForEach-Object { Get-EntityValue $_ $k } | Where-Object { $_ -and -not (Match-Text $_ $needle) })
                if ($vals.Count -gt 0) { $neighbors[$k] = @(Get-CountMap ($vals | ForEach-Object { [pscustomobject]@{ v = $_ } }) { param($r) $r.v }) }
            }
            return @{
                node = $needle; found = $true; events = $hits.Count
                neighbors = $neighbors
                by_technique = @(Get-CountMap $hits { param($r) $r.technique })
                sample_events = @(Get-Capped (Sort-Newest $hits))
            }
        }
        default { return @{ error = "unknown probe: $Name" } }
    }
}

function Get-Coverage {
    $read = Read-Events
    if ($read.error) { return @{ error = $read.error } }
    $total = $script:Validation.parsed + $script:Validation.failed
    $pct = if ($total -gt 0) { [math]::Round(100.0 * $script:Validation.parsed / $total, 2) } else { 0 }
    return @{
        total = $total; parsed = $script:Validation.parsed; failed = $script:Validation.failed
        coverage_pct = $pct; errors = $script:Validation.errors
    }
}

$PROBES = @(
    'plasma_overview','plasma_recent','plasma_alerts','plasma_processes',
    'plasma_network','plasma_dns','plasma_persistence','plasma_search',
    'plasma_graph_overview','plasma_graph_neighbors',
    'plasma_assessment','plasma_exposure','plasma_itdr','plasma_queue',
    'plasma_playbooks','plasma_supply','plasma_tenants','plasma_enterprise'
)

if ($List) { @{ probes = $PROBES } | ConvertTo-Json -Depth 5; exit 0 }
if ($Coverage) { Get-Coverage | ConvertTo-Json -Depth 5; exit 0 }
if (-not $Tool) { Write-Error 'Tool is required (or use -Coverage / -List)'; exit 2 }

try { $argsObj = $ArgsJson | ConvertFrom-Json } catch { @{ error = "bad ArgsJson: $($_.Exception.Message)" } | ConvertTo-Json -Depth 5; exit 2 }
$result = Invoke-Probe -Name $Tool -ProbeArgs $argsObj
$result | ConvertTo-Json -Depth 10
