package main

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/hashicorp/go-hclog"
)

const testTargetGroupARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app-tg/ghi"

// regoConfig returns the record's config as a policy reads it.
func regoConfig(t *testing.T, record *ResourceRecord) map[string]interface{} {
	t.Helper()
	input, err := regoInputMap(record.Input)
	if err != nil {
		t.Fatal(err)
	}
	return input["config"].(map[string]interface{})
}

func TestTargetGroupThresholdsReachRegoOnlyWhenAWSSentThem(t *testing.T) {
	tests := []struct {
		name          string
		healthy       *int32
		unhealthy     *int32
		wantHealthy   interface{}
		wantUnhealthy interface{}
	}{
		{name: "both present", healthy: aws.Int32(3), unhealthy: aws.Int32(2), wantHealthy: float64(3), wantUnhealthy: float64(2)},
		{name: "both absent"},
		{name: "healthy absent", unhealthy: aws.Int32(2), wantUnhealthy: float64(2)},
		{name: "unhealthy absent", healthy: aws.Int32(3), wantHealthy: float64(3)},
		{name: "zero is a value", healthy: aws.Int32(0), unhealthy: aws.Int32(0), wantHealthy: float64(0), wantUnhealthy: float64(0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := newTargetGroupRecord(AccountContext{AccountID: "123456789012"}, "us-east-1", elbv2types.TargetGroup{
				TargetGroupArn:          aws.String(testTargetGroupARN),
				HealthyThresholdCount:   tt.healthy,
				UnhealthyThresholdCount: tt.unhealthy,
			}, nil, nil, nil, time.Now())
			config := regoConfig(t, record)
			if got := config["healthy_threshold_count"]; got != tt.wantHealthy {
				t.Errorf("healthy_threshold_count = %#v, want %#v", got, tt.wantHealthy)
			}
			if got := config["unhealthy_threshold_count"]; got != tt.wantUnhealthy {
				t.Errorf("unhealthy_threshold_count = %#v, want %#v", got, tt.wantUnhealthy)
			}
		})
	}
}

func testTargetHealthRecord(targetID string, port *int32, state elbv2types.TargetHealthStateEnum) *ResourceRecord {
	return newTargetHealthRecord(AccountContext{AccountID: "123456789012"}, "us-east-1", testTargetGroupARN, elbv2types.TargetHealthDescription{
		Target:       &elbv2types.TargetDescription{Id: aws.String(targetID), Port: port},
		TargetHealth: &elbv2types.TargetHealth{State: state},
	}, nil, nil, time.Now())
}

func TestTargetOnTwoPortsGivesTwoEvidences(t *testing.T) {
	const targetID = "i-1234567890abcdef0"
	targets := []struct {
		port  int32
		state elbv2types.TargetHealthStateEnum
	}{
		{8080, elbv2types.TargetHealthStateEnumUnhealthy},
		{8081, elbv2types.TargetHealthStateEnumHealthy},
	}

	plugin := &CompliancePlugin{logger: hclog.NewNullLogger()}
	policyDir := writeFixturePolicy(t, resourceTypeTargetHealth)
	uuids := map[string]string{}
	for _, target := range targets {
		port := strconv.Itoa(int(target.port))
		record := testTargetHealthRecord(targetID, aws.Int32(target.port), target.state)
		wantID := "app-tg/ghi/" + targetID + "/" + port
		if record.Input.Resource.ID != wantID || record.Labels["resource_id"] != wantID {
			t.Errorf("port %s: resource id = %q, label = %q, want %q", port, record.Input.Resource.ID, record.Labels["resource_id"], wantID)
		}
		if want := "aws-elbv2-target-health/123456789012/us-east-1/" + wantID; record.SubjectID != want {
			t.Errorf("port %s: subject id = %q, want %q", port, record.SubjectID, want)
		}
		if got := record.Labels["target_port"]; got != port {
			t.Errorf("target_port label = %q, want %q", got, port)
		}
		// allowed_unhealthy_target_ids matches on the bare target id.
		if got := record.Labels["target_id"]; got != targetID {
			t.Errorf("target_id label = %q, want %q", got, targetID)
		}
		config := regoConfig(t, record)
		if config["target_id"] != targetID {
			t.Errorf("config.target_id = %#v, want %q", config["target_id"], targetID)
		}
		if config["target_port"] != float64(target.port) {
			t.Errorf("config.target_port = %#v, want %s", config["target_port"], port)
		}

		evidence, err := plugin.evaluateRecord(context.Background(), []string{policyDir}, record, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(evidence) != 1 {
			t.Fatalf("evidence count = %d, want 1", len(evidence))
		}
		uuids[evidence[0].UUID] = port
	}
	if len(uuids) != 2 {
		t.Errorf("evidence UUIDs = %v, want one per port", uuids)
	}
}

// Lambda targets have no port: nothing is appended to their identity, and no port is made up.
func TestTargetWithoutPortKeepsItsIdentity(t *testing.T) {
	const targetID = "arn:aws:lambda:us-east-1:123456789012:function:orders"
	record := testTargetHealthRecord(targetID, nil, elbv2types.TargetHealthStateEnumHealthy)
	if want := "app-tg/ghi/" + targetID; record.Input.Resource.ID != want {
		t.Errorf("resource id = %q, want %q", record.Input.Resource.ID, want)
	}
	if port, ok := record.Labels["target_port"]; ok {
		t.Errorf("target_port label = %q, want none", port)
	}
	port, ok := regoConfig(t, record)["target_port"]
	if !ok || port != nil {
		t.Errorf("config.target_port = %#v (present: %t), want null", port, ok)
	}
}
