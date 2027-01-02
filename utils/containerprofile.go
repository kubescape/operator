package utils

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/armosec/armoapi-go/apis"
	pkgwlid "github.com/armosec/utils-k8s-go/wlid"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	helpersv1 "github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	kssc "github.com/kubescape/storage/pkg/generated/clientset/versioned"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// HostNamespace is the synthetic namespace node-agent puts in the WLID of the host
// pseudo-container, wlid://cluster-<cluster>/namespace-host/host-<node>.
const HostNamespace = "host"

// HostNodeFromWlid returns the node a host WLID refers to, and false for any other WLID.
func HostNodeFromWlid(wlid string) (string, bool) {
	r := pkgwlid.RestoreMicroserviceIDs(wlid)
	if len(r) < 4 || r[1] != HostNamespace || !strings.EqualFold(r[2], "host") || r[3] == "" {
		return "", false
	}
	return r[3], true
}

// IsHostContainerProfile returns the node of a ContainerProfile written by node-agent's
// host monitoring, which carries both a host WLID and the Node workload kind.
func IsHostContainerProfile(obj *v1beta1.ContainerProfile) (string, bool) {
	if obj == nil || obj.Labels[helpersv1.RelatedKindMetadataKey] != "Node" {
		return "", false
	}
	return HostNodeFromWlid(obj.Annotations[helpersv1.WlidMetadataKey])
}

// ContainerProfileFilterNamespace returns the namespace the namespace filters apply to
// for a ContainerProfile scan. That is the profile's namespace, except for the host,
// whose profile node-agent stores in its own namespace (usually kubescape, which is
// excluded by default): the host is filtered as namespace "host".
func ContainerProfileFilterNamespace(wlid, profileNamespace string) string {
	if _, ok := HostNodeFromWlid(wlid); ok {
		return HostNamespace
	}
	return profileNamespace
}

// IsHostContainerProfileArgs reports whether a ContainerProfile scan command carries
// consistent host metadata. When ArgsKind is present, it must be the string "Node";
// when ArgsKind is absent (legacy callers), only a pod-less command with a host WLID matches.
func IsHostContainerProfileArgs(wlid string, args map[string]interface{}, hasPod bool) bool {
	if hasPod {
		return false
	}
	if rawKind, hasKind := args[ArgsKind]; hasKind {
		kind, ok := rawKind.(string)
		if !ok || kind != "Node" {
			return false
		}
	}
	_, ok := HostNodeFromWlid(wlid)
	return ok
}

func SkipContainerProfile(annotations map[string]string) (bool, error) {
	ann := []string{
		"", // empty string for backward compatibility
		helpersv1.Learning,
		helpersv1.Completed,
	}

	if len(annotations) == 0 {
		return true, fmt.Errorf("no annotations") // skip
	}

	if _, ok := annotations[helpersv1.ReportSeriesIdMetadataKey]; ok {
		return true, nil // skip TS profiles
	}
	if status, ok := annotations[helpersv1.StatusMetadataKey]; ok && !slices.Contains(ann, status) {
		return true, fmt.Errorf("invalid status")
	}
	if val, ok := annotations[helpersv1.InstanceIDMetadataKey]; !ok || val == "" {
		return true, fmt.Errorf("missing InstanceID annotation") // skip
	}
	if val, ok := annotations[helpersv1.WlidMetadataKey]; !ok || val == "" {
		return true, fmt.Errorf("missing WLID annotation") // skip
	}

	return false, nil // do not skip
}

// GetContainerProfileForRelevancyScan retrieves an container profile from the storage client based on the provided slug and namespace
// If the container profile is found, and it should not be skipped (i.e. correct status, InstanceID and WLID annotations), it is returned, otherwise nil
func GetContainerProfileForRelevancyScan(ctx context.Context, storageClient kssc.Interface, slug, namespace string) *v1beta1.ContainerProfile {
	profile, err := storageClient.SpdxV1beta1().ContainerProfiles(namespace).Get(ctx, slug, metav1.GetOptions{ResourceVersion: "metadata"})
	if err == nil && profile != nil {
		if skip, err := SkipContainerProfile(profile.Annotations); skip {
			logger.L().Info("found container profile, but skipping", helpers.Error(err), helpers.String("id", slug), helpers.String("namespace", namespace),
				helpers.Interface("annotations", profile.Annotations))
			return nil
		} else {
			logger.L().Info("found container profile", helpers.String("id", slug), helpers.String("namespace", namespace))
			return profile
		}
	} else {
		logger.L().Info("container profile not found", helpers.String("id", slug), helpers.String("namespace", namespace))
	}
	return nil
}

func GetContainerProfileScanCommand(profile *v1beta1.ContainerProfile, pod *corev1.Pod) *apis.Command {
	return &apis.Command{
		Wlid:        profile.Annotations[helpersv1.WlidMetadataKey],
		CommandName: CommandScanContainerProfile,
		Args: map[string]interface{}{
			ArgsName:      profile.Name,
			ArgsNamespace: profile.Namespace,
			ArgsPod:       pod,
			ArgsKind:      profile.Labels[helpersv1.RelatedKindMetadataKey],
		},
	}
}
