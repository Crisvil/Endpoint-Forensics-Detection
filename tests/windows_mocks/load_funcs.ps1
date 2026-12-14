param([string]$Script, [string[]]$Functions, [string[]]$Variables)
$t = $null; $e = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$t, [ref]$e)
$code = New-Object System.Text.StringBuilder
foreach ($v in $Variables) {
    $a = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq "`$$v" -and $n.Parent.Parent -eq $ast }, $true) | Select-Object -First 1
    if ($a) { [void]$code.AppendLine($a.Extent.Text) }
}
foreach ($f in $Functions) {
    $d = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $f }, $true) | Select-Object -First 1
    if ($d) { [void]$code.AppendLine($d.Extent.Text) } else { throw "function $f not found" }
}
$code.ToString()
