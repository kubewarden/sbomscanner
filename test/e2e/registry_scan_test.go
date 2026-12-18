package e2e

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/e2e-framework/klient/k8s"
	"sigs.k8s.io/e2e-framework/klient/k8s/resources"
	"sigs.k8s.io/e2e-framework/klient/wait"
	"sigs.k8s.io/e2e-framework/klient/wait/conditions"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/features"

	"github.com/kubewarden/sbomscanner/api"
	storagev1alpha1 "github.com/kubewarden/sbomscanner/api/storage/v1alpha1"
	v1alpha1 "github.com/kubewarden/sbomscanner/api/v1alpha1"
)

// e2e tests share a single Kind cluster managed by TestMain and create
// cluster-wide resources, so they must run sequentially.
func TestRegistryScan(t *testing.T) {
	registryName := "test-registry"
	registryURI := "ghcr.io"
	registryRepository := "kubewarden/sbomscanner/test-assets/golang"
	totalImages := 7 // Current number of images in the test-assets/golang directory

	labelSelector := labels.FormatLabels(
		map[string]string{api.LabelManagedByKey: api.LabelManagedByValue},
	)

	f := features.New("Scan a Registry").
		Assess("Create a Registry", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			registry := &v1alpha1.Registry{
				Name:      registryName,
				Namespace: cfg.Namespace(),
				Spec: v1alpha1.RegistrySpec{
					URI: registryURI,
					Repositories: []v1alpha1.Repository{
						{
							Name: registryRepository,
						},
					},
				},
			}
			err := cfg.Client().Resources().Create(ctx, registry)
			require.NoError(t, err)
			return ctx
		}).
		Assess("Create a VEXHub", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			vexHub := &v1alpha1.VEXHub{
				Name: "kubewarden-vexhub",
				Spec: v1alpha1.VEXHubSpec{
					URL:     "https://github.com/rancher/vexhub",
					Enabled: true,
				},
			}
			err := cfg.Client().Resources().Create(ctx, vexHub)
			require.NoError(t, err)

			return ctx
		}).
		Assess("Create a ScanJob", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			scanJob := &v1alpha1.ScanJob{
				Name:      "test-scanjob",
				Namespace: cfg.Namespace(),
				Spec: v1alpha1.ScanJobSpec{
					Registry: registryName,
				},
			}
			err := cfg.Client().Resources().Create(ctx, scanJob)
			require.NoError(t, err)

			return ctx
		}).
		Assess("Wait for the ScanJob to complete", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			scanJob := &v1alpha1.ScanJob{Name: "test-scanjob", Namespace: cfg.Namespace()}

			err := wait.For(conditions.New(cfg.Client().Resources()).ResourceMatch(scanJob, func(object k8s.Object) bool {
				s := object.(*v1alpha1.ScanJob)
				return s.IsComplete()
			}))
			require.NoError(t, err, "Timeout waiting for ScanJob to complete")

			return ctx
		}).
		Assess("Verify the Image is created", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			images := storagev1alpha1.ImageList{}
			err := wait.For(conditions.New(cfg.Client().Resources(cfg.Namespace())).ResourceListN(
				&images,
				totalImages,
				resources.WithLabelSelector(labelSelector)),
			)
			require.NoError(t, err)

			return ctx
		}).
		Assess("Verify the SPDX SBOM is created", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			sboms := storagev1alpha1.SBOMList{}
			err := wait.For(conditions.New(cfg.Client().Resources(cfg.Namespace())).ResourceListN(
				&sboms,
				totalImages,
				resources.WithLabelSelector(labelSelector)),
			)
			require.NoError(t, err)

			return ctx
		}).
		Assess("Verify the VulnerabilityReport is created", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			vulnReports := storagev1alpha1.VulnerabilityReportList{}
			err := wait.For(conditions.New(cfg.Client().Resources(cfg.Namespace())).ResourceListN(
				&vulnReports,
				totalImages,
				resources.WithLabelSelector(labelSelector)),
			)
			require.NoError(t, err)

			return ctx
		}).
		Assess("Restart the storage and verify the scan results remain", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			scanResultResources := cfg.Client().Resources(cfg.Namespace())
			scanResultKinds := []struct {
				name    string
				newList func() k8s.ObjectList
			}{
				{name: "Image", newList: func() k8s.ObjectList { return &storagev1alpha1.ImageList{} }},
				{name: "SBOM", newList: func() k8s.ObjectList { return &storagev1alpha1.SBOMList{} }},
				{name: "VulnerabilityReport", newList: func() k8s.ObjectList { return &storagev1alpha1.VulnerabilityReportList{} }},
			}

			// Record the resource version of each list before the restart.
			listResourceVersions := make(map[string]string, len(scanResultKinds))
			for _, kind := range scanResultKinds {
				list := kind.newList()
				err := scanResultResources.List(ctx, list, resources.WithLabelSelector(labelSelector))
				require.NoError(t, err)
				require.Equal(t, totalImages, meta.LenList(list), "unexpected number of %s objects before the restart", kind.name)
				listResourceVersions[kind.name] = list.GetResourceVersion()
			}

			// Restart the storage in the same way as "kubectl rollout restart".
			storageDeployment := &appsv1.Deployment{}
			err := cfg.Client().Resources().Get(ctx, releaseName+"-storage", namespace, storageDeployment)
			require.NoError(t, err)
			if storageDeployment.Spec.Template.Annotations == nil {
				storageDeployment.Spec.Template.Annotations = map[string]string{}
			}
			storageDeployment.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = time.Now().Format(time.RFC3339)
			err = cfg.Client().Resources().Update(ctx, storageDeployment)
			require.NoError(t, err)

			err = wait.For(conditions.New(cfg.Client().Resources()).ResourceMatch(storageDeployment, func(object k8s.Object) bool {
				deployment := object.(*appsv1.Deployment)
				desiredReplicas := ptr.Deref(deployment.Spec.Replicas, 1)
				return deployment.Status.ObservedGeneration >= deployment.Generation &&
					deployment.Status.UpdatedReplicas == desiredReplicas &&
					deployment.Status.ReadyReplicas == desiredReplicas &&
					deployment.Status.Replicas == desiredReplicas
			}), wait.WithTimeout(5*time.Minute))
			require.NoError(t, err, "Timeout waiting for the storage rollout to complete")

			// Wait until the storage API is available again.
			err = wait.For(func(ctx context.Context) (bool, error) {
				err := scanResultResources.List(ctx, &storagev1alpha1.SBOMList{})
				return err == nil, nil
			})
			require.NoError(t, err, "Timeout waiting for the storage API to be available")

			// A client sends a list with its last resource version after a watch fails.
			// The list must hold all objects, not only the objects that changed since that version.
			for _, kind := range scanResultKinds {
				list := kind.newList()
				err := scanResultResources.List(ctx, list,
					resources.WithLabelSelector(labelSelector),
					func(listOptions *metav1.ListOptions) {
						listOptions.ResourceVersion = listResourceVersions[kind.name]
					},
				)
				require.NoError(t, err)
				require.Equal(t, totalImages, meta.LenList(list),
					"unexpected number of %s objects in a list with resource version %s", kind.name, listResourceVersions[kind.name])
			}

			// The garbage collector deletes the objects that are missing from its list.
			// Make sure that no object disappears after the restart.
			require.Never(t, func() bool {
				for _, kind := range scanResultKinds {
					list := kind.newList()
					err := scanResultResources.List(ctx, list, resources.WithLabelSelector(labelSelector))
					if err != nil {
						// A list that fails gives no information about the objects.
						continue
					}
					if meta.LenList(list) < totalImages {
						return true
					}
				}
				return false
			}, 90*time.Second, 5*time.Second, "scan results disappeared after the storage restart")

			// Make sure that at least one list of each kind succeeded with all the objects.
			for _, kind := range scanResultKinds {
				err := wait.For(conditions.New(scanResultResources).ResourceListN(
					kind.newList(),
					totalImages,
					resources.WithLabelSelector(labelSelector)),
				)
				require.NoError(t, err, "Timeout waiting for the %s objects after the restart", kind.name)
			}

			return ctx
		}).
		Assess("Verify the OwnerReference deletion", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			// Get all the VulnerabilityReport/Image/SBOM associated with the Registry
			images := storagev1alpha1.ImageList{}
			err := wait.For(conditions.New(cfg.Client().Resources()).ResourceListN(
				&images,
				totalImages,
				resources.WithLabelSelector(labelSelector),
			))
			require.NoError(t, err)

			sboms := storagev1alpha1.SBOMList{}
			err = wait.For(conditions.New(cfg.Client().Resources()).ResourceListN(
				&sboms,
				totalImages,
				resources.WithLabelSelector(labelSelector)),
			)
			require.NoError(t, err)

			vulnReports := storagev1alpha1.VulnerabilityReportList{}
			err = wait.For(conditions.New(cfg.Client().Resources()).ResourceListN(
				&vulnReports,
				totalImages,
				resources.WithLabelSelector(labelSelector)),
			)
			require.NoError(t, err)

			// Delete the Registry CR
			registry := &v1alpha1.Registry{
				Name: registryName, Namespace: cfg.Namespace(),
			}
			err = cfg.Client().Resources().Delete(ctx, registry)
			require.NoError(t, err)

			// Wait for the deletion, with order: VulnerabilityReport/Image/SBOM/Registry
			err = wait.For(conditions.New(cfg.Client().Resources()).ResourcesDeleted(&vulnReports))
			require.NoError(t, err)
			err = wait.For(conditions.New(cfg.Client().Resources()).ResourcesDeleted(&sboms))
			require.NoError(t, err)
			err = wait.For(conditions.New(cfg.Client().Resources()).ResourcesDeleted(&images))
			require.NoError(t, err)
			err = wait.For(conditions.New(cfg.Client().Resources()).ResourceDeleted(registry))
			require.NoError(t, err)
			// Verify the ScanJob is deleted
			err = wait.For(conditions.New(cfg.Client().Resources()).ResourceDeleted(&v1alpha1.ScanJob{
				Name:      "test-scanjob",
				Namespace: cfg.Namespace(),
			}))
			require.NoError(t, err)

			return ctx
		})

	testenv.Test(t, f.Feature())
}
