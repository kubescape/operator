package utils

import (
	"context"
	"encoding/json"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/kubescape/backend/pkg/command/types/v1alpha1"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/k8sinterface"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Commands list of commands received from websocket
type SessionObj struct {
	CustomerGUID string
	JobID        string
	Timestamp    time.Time
	Command      *apis.Command `json:"command"`
	ParentJobID  string
	// optional - if command was created by an OperatorCommand CRD
	ParentCommandDetails *OperatorCommandDetails `json:"parentCommandDetails,omitempty"`
}

type OperatorCommandDetails struct {
	Command   *v1alpha1.OperatorCommand
	StartedAt time.Time
	Client    *k8sinterface.KubernetesApi
}

type patchStatus struct {
	errors    []error
	success   bool
	pending   bool
	unstarted bool
	payload   []byte
}

func WithPayload(payload []byte) func(*patchStatus) {
	return func(s *patchStatus) {
		s.payload = payload
	}
}

func WithMultipleErrors(errors []error) func(*patchStatus) {
	return func(s *patchStatus) {
		nonNil := make([]error, 0, len(errors))
		for _, err := range errors {
			if err != nil {
				nonNil = append(nonNil, err)
			}
		}
		s.errors = nonNil
	}
}

func WithError(err error) func(*patchStatus) {
	return func(s *patchStatus) {
		if err == nil {
			s.errors = nil
			return
		}
		s.errors = []error{err}
	}
}

func WithSuccess() func(*patchStatus) {
	return func(s *patchStatus) {
		s.success = true
	}
}

func WithPending() func(*patchStatus) {
	return func(s *patchStatus) {
		s.pending = true
	}
}

// WithUnstarted marks a command as claimed by the operator without marking it started or completed.
func WithUnstarted() func(*patchStatus) {
	return func(s *patchStatus) {
		s.unstarted = true
		s.pending = true
	}
}

func (s *SessionObj) SetOperatorCommandStatus(ctx context.Context, options ...func(*patchStatus)) error {
	// if the command was not created by an OperatorCommand CRD, do nothing
	if s == nil || s.ParentCommandDetails == nil || s.ParentCommandDetails.Command == nil ||
		s.ParentCommandDetails.Client == nil || s.ParentCommandDetails.Client.GetDynamicClient() == nil {
		return nil
	}

	ps := &patchStatus{}
	for _, o := range options {
		if o != nil {
			o(ps)
		}
	}

	nonNilErrors := make([]error, 0, len(ps.errors))
	for _, err := range ps.errors {
		if err != nil {
			nonNilErrors = append(nonNilErrors, err)
		}
	}

	status := v1alpha1.OperatorCommandStatus{
		Executer:  "operator",
		Started:   !ps.unstarted,
		Completed: !ps.pending,
		Payload:   ps.payload,
	}
	if !ps.unstarted {
		status.StartedAt = &metav1.Time{Time: s.ParentCommandDetails.StartedAt}
	}
	if !ps.pending {
		status.CompletedAt = &metav1.Time{Time: time.Now()}
	}

	if len(nonNilErrors) == 1 {
		status.Error = &v1alpha1.OperatorCommandStatusError{Message: nonNilErrors[0].Error()}
	} else if len(nonNilErrors) > 1 {
		status.Error = &v1alpha1.OperatorCommandStatusError{Message: "Failed with multiple errors"}

		// convert all errors to strings and store them in the payload
		errorMessages := make([]string, len(nonNilErrors))
		for i, err := range nonNilErrors {
			errorMessages[i] = err.Error()
		}

		// Marshal []string to JSON
		payload, err := json.Marshal(errorMessages)
		if err != nil {
			return err
		}
		status.Payload = payload
	}

	patchBytes, err := json.Marshal(map[string]v1alpha1.OperatorCommandStatus{"status": status})
	if err != nil {
		logger.L().Error("patchCommandStatus - failed to marshal status patch", helpers.Error(err))
		return err
	}

	_, err = s.ParentCommandDetails.Client.GetDynamicClient().Resource(v1alpha1.SchemaGroupVersionResource).Namespace(s.ParentCommandDetails.Command.Namespace).Patch(
		ctx,
		s.ParentCommandDetails.Command.Name,
		types.MergePatchType,
		patchBytes,
		metav1.PatchOptions{},
		"status",
	)
	if err != nil {
		logger.L().Error("patchCommandStatus - failed to patch command status", helpers.Error(err))
		return err
	}
	logger.L().Info("patchCommandStatus: command status patched successfully")
	return nil
}

type ContainerData struct {
	ImageTag      string // imageTag (from container.Image)
	ImageID       string // imageID (from containerStatus.ImageID)
	InstanceID    string // instanceID.GetStringFormatted()
	ContainerName string // containerName
	ContainerType string // containerType (init or regular)
	Slug          string // represent the unique identifier of the container
	Wlid          string // workloadID
}

// CredStruct holds the various credentials needed to do login into CA BE
type CredStruct struct {
	User     string `json:"user"`
	Password string `json:"password"`
	Customer string `json:"customer"`
}

type Job struct {
	// OnFailure releases a pending dispatch when the worker cannot submit it.
	OnFailure  func()
	ctx        context.Context
	sessionObj SessionObj
}

func (j *Job) Context() context.Context {
	return j.ctx
}

func (j *Job) Obj() SessionObj {
	return j.sessionObj
}

func (j *Job) SetContext(ctx context.Context) {
	j.ctx = ctx
}

func (j *Job) SetObj(sessionObj SessionObj) {
	j.sessionObj = sessionObj
}
