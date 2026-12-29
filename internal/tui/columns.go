package tui

import "sort"

type tableRow map[string]string

type columnSpec struct {
	Key   string
	Title string
	Width int
	// Bare marks an icon-only column: no title text and no cell
	// separators on either side of it.
	Bare bool
}

var preferredColumns = map[string][]string{
	"targets": {"State", "Domain", "Started"},
	"hosts":   {"Host", "Class"},
	"logs":    {"Time", "Source", "Phase", "Scope", "Target", "Run", "Event", "Observed", "Refs"},
	"ips":     {"IP", "ASN"},
}

func columnsForSection(section string, rows []tableRow, width int) ([]columnSpec, int) {
	keySet := map[string]bool{}
	for _, row := range rows {
		for key := range row {
			keySet[key] = true
		}
	}
	if len(keySet) == 0 {
		return nil, 0
	}
	ordered := make([]string, 0, len(keySet))
	added := map[string]bool{}
	for _, key := range preferredColumns[section] {
		if keySet[key] {
			ordered = append(ordered, key)
			added[key] = true
		}
	}
	rest := make([]string, 0, len(keySet))
	for key := range keySet {
		if !added[key] {
			rest = append(rest, key)
		}
	}
	sort.Strings(rest)
	ordered = append(ordered, rest...)

	columns := make([]columnSpec, 0, len(ordered))
	for _, key := range ordered {
		bare := section == "targets" && key == "State"
		maxWidth := 0
		if !bare {
			maxWidth = displayWidth(key)
		}
		for _, row := range rows {
			if valueWidth := displayWidth(row[key]); valueWidth > maxWidth {
				maxWidth = valueWidth
			}
		}
		maxCap := 32
		switch key {
		case "Host", "Hosts":
			maxCap = 48
		case "IP":
			maxCap = 45
		case "ASN":
			maxCap = 48
		case "Event":
			maxCap = 160
		case "Observed":
			maxCap = 80
		case "Refs":
			maxCap = 48
		case "Run":
			maxCap = 8
		}
		if maxWidth > maxCap {
			maxWidth = maxCap
		}
		if maxWidth < 4 {
			maxWidth = 4
		}
		columns = append(columns, columnSpec{Key: key, Title: key, Width: maxWidth, Bare: bare})
	}
	dropped := 0
	available := width - 2
	if tableWidth(columns) > available {
		for i := range columns {
			if columns[i].Key != "Event" && columns[i].Key != "Observed" && columns[i].Key != "Refs" {
				continue
			}
			minimum := 12
			if columns[i].Key != "Event" {
				minimum = 8
			}
			if columns[i].Width <= minimum {
				continue
			}
			over := tableWidth(columns) - available
			if over <= 0 {
				break
			}
			reducible := columns[i].Width - minimum
			if over > reducible {
				over = reducible
			}
			columns[i].Width -= over
		}
	}
	for len(columns) > 1 && tableWidth(columns) > available {
		columns = columns[:len(columns)-1]
		dropped++
	}
	if len(columns) == 1 && columns[0].Width > available {
		columns[0].Width = maxInt(4, available)
	}
	return columns, dropped
}

func tableWidth(columns []columnSpec) int {
	total := 0
	for i, column := range columns {
		if i > 0 && !columns[i-1].Bare && !column.Bare {
			total += 3
		}
		total += column.Width
	}
	return total
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
