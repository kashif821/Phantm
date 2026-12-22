package ui

import (
	"fmt"
	"io"
)

type Printer struct {
	Out io.Writer
	Err io.Writer
}

func New(out, err io.Writer) *Printer {
	return &Printer{Out: out, Err: err}
}

func (p *Printer) Info(format string, args ...any) {
	p.message(p.Out, "[INFO]", format, args...)
}

func (p *Printer) Warning(format string, args ...any) {
	p.message(p.Out, "[WARNING]", format, args...)
}

func (p *Printer) Success(format string, args ...any) {
	p.message(p.Out, "[SUCCESS]", format, args...)
}

func (p *Printer) Error(format string, args ...any) {
	p.message(p.Err, "[ERROR]", format, args...)
}

func (p *Printer) Line(format string, args ...any) {
	if p.Out == nil {
		return
	}
	fmt.Fprintf(p.Out, format+"\n", args...)
}

func (p *Printer) message(w io.Writer, prefix, format string, args ...any) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "%s %s\n", prefix, fmt.Sprintf(format, args...))
}
