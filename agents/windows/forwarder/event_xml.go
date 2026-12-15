package main

import (
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// WindowsEventRecord matches siem/normaliser.py _normalise_windows JSON expectations.
type WindowsEventRecord struct {
	System    WindowsSystemMeta `json:"System"`
	EventData map[string]string `json:"EventData,omitempty"`
	UserData  map[string]any    `json:"UserData,omitempty"`
	Message   string            `json:"Message,omitempty"`
}

type WindowsSystemMeta struct {
	Channel       string              `json:"Channel"`
	Provider      WindowsProviderMeta `json:"Provider"`
	EventID       int                 `json:"EventID"`
	EventRecordID uint64              `json:"EventRecordID"`
	Computer      string              `json:"Computer"`
	TimeCreated   WindowsTimeMeta     `json:"TimeCreated"`
}

type WindowsProviderMeta struct {
	Name string `json:"Name"`
}

type WindowsTimeMeta struct {
	SystemTime string `json:"SystemTime"`
}

type rawXMLEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID       string `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
		Channel       string `xml:"Channel"`
		Computer      string `xml:"Computer"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Items []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData rawUserDataNode `xml:"UserData"`
}

type rawUserDataNode struct {
	Values map[string]any
}

func (u *rawUserDataNode) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	values := make(map[string]any)
	// Walk inside <UserData>, preserving nested tag text (e.g. LogFileCleared.SubjectUserName).
	var stack []string
	var text strings.Builder
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			text.Reset()
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			if len(stack) == 0 {
				u.Values = values
				return nil
			}
			key := stack[len(stack)-1]
			val := strings.TrimSpace(text.String())
			stack = stack[:len(stack)-1]
			text.Reset()
			if val != "" && len(stack) >= 0 {
				values[key] = val
			}
		}
	}
	u.Values = values
	return nil
}

func parseWindowsEventXML(xmlStr string, fallbackChannel string) (WindowsEventRecord, error) {
	var parsed rawXMLEvent
	if err := xml.Unmarshal([]byte(xmlStr), &parsed); err != nil {
		return WindowsEventRecord{}, fmt.Errorf("parse event xml: %w", err)
	}
	eventID, err := strconv.Atoi(strings.TrimSpace(parsed.System.EventID))
	if err != nil {
		return WindowsEventRecord{}, fmt.Errorf("invalid EventID %q: %w", parsed.System.EventID, err)
	}
	channel := strings.TrimSpace(parsed.System.Channel)
	if channel == "" {
		channel = strings.TrimSpace(fallbackChannel)
	}
	eventData := make(map[string]string, len(parsed.EventData.Items))
	for i, item := range parsed.EventData.Items {
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = fmt.Sprintf("Data%d", i+1)
		}
		val := strings.TrimSpace(item.Value)
		if val != "" {
			eventData[name] = val
		}
	}

	msg := buildSummaryMessage(channel, eventID, eventData, parsed.UserData.Values)
	return WindowsEventRecord{
		System: WindowsSystemMeta{
			Channel:       channel,
			Provider:      WindowsProviderMeta{Name: strings.TrimSpace(parsed.System.Provider.Name)},
			EventID:       eventID,
			EventRecordID: parsed.System.EventRecordID,
			Computer:      strings.TrimSpace(parsed.System.Computer),
			TimeCreated:   WindowsTimeMeta{SystemTime: strings.TrimSpace(parsed.System.TimeCreated.SystemTime)},
		},
		EventData: eventData,
		UserData:  parsed.UserData.Values,
		Message:   msg,
	}, nil
}

func buildSummaryMessage(channel string, eventID int, eventData map[string]string, userData map[string]any) string {
	parts := []string{fmt.Sprintf("Windows %s Event %d", channel, eventID)}
	for _, k := range []string{"TargetUserName", "SubjectUserName", "User", "IpAddress", "CommandLine", "NewProcessName", "ServiceName", "TaskName"} {
		if v := strings.TrimSpace(eventData[k]); v != "" {
			parts = append(parts, fmt.Sprintf("%s=%s", k, v))
		}
	}
	if len(parts) == 1 && len(userData) > 0 {
		if v, ok := userData["SubjectUserName"].(string); ok && v != "" {
			parts = append(parts, fmt.Sprintf("SubjectUserName=%s", v))
		}
	}
	return strings.Join(parts, " ")
}
