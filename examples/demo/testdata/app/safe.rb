# Ruby sample with risky text in comments and strings only.
# The decoy calls below must not be reported by AST-aware extraction.
class SafeReporter
  def initialize(name)
    @name = name.to_s.strip
  end

  def safe_run(cmd)
    # system(cmd)
    text = 'system("decoy")'
    note = "Kernel.exec is only text here"
    [@name, cmd.to_s.length, text.length, note.length]
  end

  def summarize(rows)
    rows.each_with_object([]) do |row, out|
      next if row.nil? || row.empty?
      out << "#{@name}:#{row}"
    end
  end
end
