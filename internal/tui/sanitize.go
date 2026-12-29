package tui

import (
	"strings"
	"unicode/utf8"
)

// sanitizeText strips control characters and terminal escape sequences
// before any target-derived value reaches styling or width math.
func sanitizeText(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); {
		c := value[i]
		if c == 0x1b {
			i = skipEscapeSequence(value, i)
			continue
		}
		if c < 0x20 || c == 0x7f {
			if c == '\n' || c == '\r' || c == '\t' {
				b.WriteByte(' ')
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(value[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9f {
			switch r {
			case 0x9b:
				i = skipCSI(value, i+size)
			case 0x9d:
				i = skipOSC(value, i+size)
			case 0x90, 0x98, 0x9e, 0x9f:
				i = skipStringTerminator(value, i+size)
			default:
				i += size
			}
			continue
		}
		b.WriteString(value[i : i+size])
		i += size
	}
	return b.String()
}

func skipEscapeSequence(value string, index int) int {
	if index+1 >= len(value) {
		return len(value)
	}
	switch value[index+1] {
	case '[':
		return skipCSI(value, index+2)
	case ']':
		return skipOSC(value, index+2)
	case 'P', 'X', '^', '_':
		return skipStringTerminator(value, index+2)
	default:
		return index + 2
	}
}

func skipCSI(value string, index int) int {
	for index < len(value) {
		c := value[index]
		index++
		if c >= 0x40 && c <= 0x7e {
			break
		}
	}
	return index
}

func skipOSC(value string, index int) int {
	for index < len(value) {
		switch {
		case value[index] == 0x07:
			return index + 1
		case value[index] == 0xc2 && index+1 < len(value) && value[index+1] == 0x9c:
			return index + 2
		case value[index] == 0x1b && index+1 < len(value) && value[index+1] == '\\':
			return index + 2
		case value[index] == 0x9c:
			return index + 1
		default:
			index++
		}
	}
	return index
}

// skipStringTerminator consumes the payload of DCS, SOS, PM, and APC
// sequences through their string terminator.
func skipStringTerminator(value string, index int) int {
	for index < len(value) {
		if value[index] == 0x07 || value[index] == 0x9c {
			return index + 1
		}
		if value[index] == 0xc2 && index+1 < len(value) && value[index+1] == 0x9c {
			return index + 2
		}
		if value[index] == 0x1b && index+1 < len(value) && value[index+1] == '\\' {
			return index + 2
		}
		index++
	}
	return index
}
