package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kubewarden/sbomscanner/api"
	storagev1alpha1 "github.com/kubewarden/sbomscanner/api/storage/v1alpha1"
	"github.com/kubewarden/sbomscanner/api/v1alpha1"
	registryClient "github.com/kubewarden/sbomscanner/internal/handlers/registry"
	messagingMocks "github.com/kubewarden/sbomscanner/internal/messaging/mocks"
)

// A workload digest that the registry no longer serves must not stop the scan of the other images.
func TestCreateCatalogHandler_Handle_MissingImage(t *testing.T) {
	const missingDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	for _, test := range []struct {
		name          string
		missingStatus int
		wantErr       bool
		listedTag     bool
	}{
		{name: "missing image is skipped", missingStatus: http.StatusNotFound},
		{name: "last listed tag disappears", missingStatus: http.StatusNotFound, listedTag: true},
		{name: "unauthorized", missingStatus: http.StatusUnauthorized, wantErr: true},
		{name: "server error", missingStatus: http.StatusInternalServerError, wantErr: true},
		{name: "registry failure still fails the job", missingStatus: http.StatusForbidden, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			registryHandler := registry.New(registry.Logger(slog.NewLogLogger(slog.DiscardHandler, slog.LevelInfo)))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/missing/tags/list" {
					_, _ = io.WriteString(w, `{"name":"missing","tags":["gone"]}`)
					return
				}
				if strings.HasSuffix(r.URL.Path, missingDigest) || strings.HasSuffix(r.URL.Path, "/manifests/gone") {
					w.WriteHeader(test.missingStatus)
					return
				}
				registryHandler.ServeHTTP(w, r)
			}))
			defer server.Close()
			host := strings.TrimPrefix(server.URL, "http://")

			image, err := random.Image(64, 1)
			require.NoError(t, err)
			config, err := image.ConfigFile()
			require.NoError(t, err)
			config = config.DeepCopy()
			config.OS, config.Architecture = "linux", "amd64"
			image, err = mutate.ConfigFile(image, config)
			require.NoError(t, err)
			digest, err := image.Digest()
			require.NoError(t, err)
			ref, err := name.NewDigest(fmt.Sprintf("%s/present@%s", host, digest))
			require.NoError(t, err)
			require.NoError(t, remote.Write(ref, image))

			workloadRepository := func(repository, digest string) v1alpha1.Repository {
				return v1alpha1.Repository{
					Name:          repository,
					MatchOperator: v1alpha1.MatchOperatorOr,
					MatchConditions: []v1alpha1.MatchCondition{
						{Name: "tag-" + digest, Expression: fmt.Sprintf("tag == %q", digest)},
					},
				}
			}
			testRegistry := &v1alpha1.Registry{}
			testRegistry.Name = "test-registry"
			testRegistry.Namespace = "default"
			testRegistry.Labels = map[string]string{
				api.LabelManagedByKey:    api.LabelManagedByValue,
				api.LabelWorkloadScanKey: api.LabelWorkloadScanValue,
			}
			testRegistry.Spec.URI = host
			testRegistry.Spec.Repositories = []v1alpha1.Repository{
				workloadRepository("missing", missingDigest),
				workloadRepository("present", digest.String()),
			}
			identifier := missingDigest
			if test.listedTag {
				identifier = "gone"
				testRegistry.Labels = nil
				testRegistry.Spec.Repositories = []v1alpha1.Repository{{Name: "missing"}}
			}
			registryData, err := json.Marshal(testRegistry)
			require.NoError(t, err)

			scanJob := &v1alpha1.ScanJob{}
			scanJob.Name = "test-scanjob"
			scanJob.Namespace = "default"
			scanJob.UID = "test-scanjob-uid"
			scanJob.Annotations = map[string]string{v1alpha1.AnnotationScanJobRegistryKey: string(registryData)}
			scanJob.Spec.Registry = testRegistry.Name

			// Scanned while the registry still served it.
			scannedBefore := imageFactory(host, "missing", identifier, "linux/amd64", missingDigest, "")
			obsolete := imageFactory(host, "obsolete", missingDigest, "linux/amd64", missingDigest, "")

			scheme := runtime.NewScheme()
			require.NoError(t, storagev1alpha1.AddToScheme(scheme))
			require.NoError(t, v1alpha1.AddToScheme(scheme))
			k8sClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(testRegistry, scanJob, scannedBefore, obsolete).
				WithStatusSubresource(&v1alpha1.ScanJob{}).
				WithIndex(&storagev1alpha1.Image{}, storagev1alpha1.IndexImageMetadataRegistry, func(obj client.Object) []string {
					image, ok := obj.(*storagev1alpha1.Image)
					if !ok {
						return nil
					}
					return []string{image.GetImageMetadata().Registry}
				}).
				Build()

			publisher := messagingMocks.NewMockPublisher(t)
			if !test.wantErr && !test.listedTag {
				publisher.On("Publish", mock.Anything, GenerateSBOMSubject, mock.Anything, mock.Anything).Return(nil).Once()
			}
			handler := NewCreateCatalogHandler(func(rt http.RoundTripper) *registryClient.Client {
				return registryClient.NewClient(rt, slog.Default())
			}, k8sClient, scheme, publisher, "sbomscanner", newNoopInstrumentation(), slog.Default())

			message, err := json.Marshal(&CreateCatalogMessage{
				ScanJob: ObjectRef{Name: scanJob.Name, Namespace: scanJob.Namespace, UID: string(scanJob.UID)},
			})
			require.NoError(t, err)
			err = handler.Handle(t.Context(), &testMessage{data: message})
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			images := &storagev1alpha1.ImageList{}
			require.NoError(t, k8sClient.List(t.Context(), images))
			require.NoError(t, k8sClient.Get(t.Context(), client.ObjectKeyFromObject(scanJob), scanJob))
			require.True(t, meta.IsStatusConditionTrue(scanJob.Status.Conditions, "ImagesSkipped"))
			if test.listedTag {
				require.Empty(t, images.Items)
				require.True(t, meta.IsStatusConditionTrue(scanJob.Status.Conditions, v1alpha1.ConditionScanJobTypeComplete))
				return
			}
			digests := []string{}
			for _, image := range images.Items {
				digests = append(digests, image.Digest)
			}
			require.ElementsMatch(t, []string{missingDigest, digest.String()}, digests)
			require.NoError(t, k8sClient.Get(t.Context(), client.ObjectKeyFromObject(scannedBefore), scannedBefore))
			require.Equal(t, 1, scanJob.Status.ImagesCount)
		})
	}
}
