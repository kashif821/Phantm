// C# sample with risky text in comments and strings only.
// Verbatim and interpolated strings below mention Process.Start to verify that
// tree-sitter extraction only reports real invocation expressions.
using System;
using System.Collections.Generic;

class Safe {
    private readonly string label;

    public Safe(string label) {
        this.label = string.IsNullOrWhiteSpace(label) ? "report" : label.Trim();
    }

    void Run(string cmd) {
        // Process.Start(cmd);
        var text = @"Process.Start(cmd)";
        var note = $"decoy {text.Length}";
        Console.WriteLine($"{label}:{note}:{cmd.Length}");
    }

    int CountRows(IEnumerable<string> rows) {
        var count = 0;
        foreach (var row in rows) {
            if (!string.IsNullOrEmpty(row)) {
                count++;
            }
        }
        return count;
    }
}
