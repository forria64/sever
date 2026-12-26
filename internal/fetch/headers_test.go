package fetch

import "testing"

func TestValidateHeaders(t *testing.T) {
	tests := []struct {
		name    string
		headers []Header
		wantErr bool
	}{
		{
			name:    "empty list passes",
			headers: nil,
			wantErr: false,
		},
		{
			name:    "valid research header",
			headers: []Header{{Name: "X-HackerOne-Research", Value: "h1username"}},
			wantErr: false,
		},
		{
			name:    "empty value allowed",
			headers: []Header{{Name: "X-Empty", Value: ""}},
			wantErr: false,
		},
		{
			name:    "empty name rejected",
			headers: []Header{{Name: "", Value: "x"}},
			wantErr: true,
		},
		{
			name:    "space in name rejected",
			headers: []Header{{Name: "Bad Header", Value: "x"}},
			wantErr: true,
		},
		{
			name:    "newline in value rejected",
			headers: []Header{{Name: "X-Ok", Value: "line\ninjected"}},
			wantErr: true,
		},
		{
			name:    "carriage return in value rejected",
			headers: []Header{{Name: "X-Ok", Value: "line\rinjected"}},
			wantErr: true,
		},
		{
			name:    "control character in value rejected",
			headers: []Header{{Name: "X-Ok", Value: "x\x00y"}},
			wantErr: true,
		},
		{
			name:    "tab in value allowed",
			headers: []Header{{Name: "X-Ok", Value: "a\tb"}},
			wantErr: false,
		},
		{
			name: "case-differing duplicate name rejected",
			headers: []Header{
				{Name: "X-HackerOne-Research", Value: "one"},
				{Name: "x-hackerone-research", Value: "two"},
			},
			wantErr: true,
		},
		{
			name:    "non-ascii in value rejected",
			headers: []Header{{Name: "X-Ok", Value: "café"}},
			wantErr: true,
		},
		{
			name:    "user-agent reserved",
			headers: []Header{{Name: "User-Agent", Value: "spoof"}},
			wantErr: true,
		},
		{
			name:    "accept reserved case-insensitive",
			headers: []Header{{Name: "accept", Value: "*/*"}},
			wantErr: true,
		},
		{
			name:    "cookie reserved",
			headers: []Header{{Name: "Cookie", Value: "session=x"}},
			wantErr: true,
		},
		{
			name:    "host reserved",
			headers: []Header{{Name: "Host", Value: "other.example"}},
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateHeaders(test.headers)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateHeaders(%+v) err = %v, wantErr %v",
					test.headers, err, test.wantErr)
			}
		})
	}
}
