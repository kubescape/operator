package mainhandler

import (
	"context"
	"time"

	"github.com/armosec/armoapi-go/apis"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/instanceidhandler"
	"github.com/kubescape/operator/utils"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
)

// Bound individual list requests and each container's preparation and submission,
// so the number of workloads does not consume a single cluster-wide deadline.
const scopedScanTimeout = 30 * time.Second

// Use a copy of the handler and API so other jobs retain their own contexts.
func (h MainHandler) scanScopedContainer(ctx context.Context, session *utils.SessionObj, pod *corev1.Pod, id instanceidhandler.IInstanceID, slug string) error {
	ctx, cancel := context.WithTimeout(ctx, scopedScanTimeout)
	defer cancel()
	api := *h.k8sAPI
	api.Context = ctx
	api.KubernetesClient = scopedClient{api.KubernetesClient, ctx}
	h.k8sAPI = &api
	data, err := utils.PodToContainerData(&api, pod, id, h.config.ClusterName())
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}

	profile := utils.GetContainerProfileForRelevancyScan(ctx, h.ksStorageClient, slug, pod.Namespace)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var cmd *apis.Command
	if profile != nil {
		cmd = utils.GetContainerProfileScanCommand(profile, pod)
		logger.L().Info("triggering container profile scan", helpers.String("wlid", cmd.Wlid), helpers.String("name", profile.Name), helpers.String("namespace", profile.Namespace))
	} else {
		cmd = &apis.Command{
			Wlid:        data.Wlid,
			CommandName: apis.TypeScanImages,
			Args: map[string]interface{}{
				utils.ArgsContainerData: data,
				utils.ArgsPod:           pod,
			},
		}
		logger.L().Info("triggering scan image", helpers.String("id", cmd.GetID()), helpers.String("slug", slug), helpers.String("containerName", data.ContainerName), helpers.String("imageTag", data.ImageTag), helpers.String("imageID", data.ImageID))
	}

	child := utils.NewSessionObj(ctx, h.config, cmd, session.JobID, "")
	err = h.HandleSingleRequest(ctx, child)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		logger.L().Error("failed to complete action", helpers.Error(err), helpers.String("id", cmd.GetID()), helpers.String("slug", slug))
		return err
	}
	logger.L().Info("action completed successfully", helpers.String("id", cmd.GetID()), helpers.String("slug", slug))
	return nil
}

// k8s-interface v0.0.231 uses context.Background for individual image pull
// Secret GETs even when KubernetesApi.Context is set. Keep those reads within
// the scope of this job without modifying the shared client or its transport.
type scopedClient struct {
	kubernetes.Interface
	ctx context.Context
}

func (c scopedClient) CoreV1() typedcore.CoreV1Interface {
	return scopedCore{c.Interface.CoreV1(), c.ctx}
}

type scopedCore struct {
	typedcore.CoreV1Interface
	ctx context.Context
}

func (c scopedCore) Secrets(namespace string) typedcore.SecretInterface {
	return scopedSecrets{c.CoreV1Interface.Secrets(namespace), c.ctx}
}

type scopedSecrets struct {
	typedcore.SecretInterface
	ctx context.Context
}

func (s scopedSecrets) Get(ctx context.Context, name string, opts metav1.GetOptions) (*corev1.Secret, error) {
	if ctx.Done() == nil {
		ctx = s.ctx
	}
	return s.SecretInterface.Get(ctx, name, opts)
}
