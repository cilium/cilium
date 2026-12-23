package model

import "google.golang.org/protobuf/types/known/anypb"

type NetworkFilter struct {
	Name   string     `json:"name"`
	Config *anypb.Any `json:"config"`
}
