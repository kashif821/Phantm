<?php
// PHP sample with risky text in comments and strings only.
// The strings mention system, unserialize, and backticks to verify that
// namespaced AST extraction ignores comments and plain string literals.
function safe_run($cmd) {
    // system($cmd);
    $text = 'unserialize($payload)';
    $hint = "shell_exec('decoy') and `ls` are only text";
    return strlen($text) + strlen($hint) + strlen($cmd);
}

function summarize_rows(array $rows) {
    $out = [];
    foreach ($rows as $row) {
        $trimmed = trim((string) $row);
        if ($trimmed !== '') {
            $out[] = $trimmed;
        }
    }
    return $out;
}
