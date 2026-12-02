targetScope = 'resourceGroup'

// ---------------------------------------------------------------------------
// Dry-run destination for Scheduling investigations, Challenges 0-3.
// Extends the starter template: keeps its tags and team-group guard, and adds
// a keyless Foundry resource, one direct-child project, one model deployment,
// a keyless Blob evidence store and a Linux App Service (Python) with managed identity.
// ---------------------------------------------------------------------------

@description('Exact team azd environment; never the coach environment.')
@minLength(1)
param environmentName string

@description('Explicit destination region (approved: westus3).')
@minLength(1)
param location string

@description('Object ID of the signed-in developer (azd sets AZURE_PRINCIPAL_ID).')
param principalId string

@description('Principal type for the developer role assignment.')
@allowed(['User', 'ServicePrincipal'])
param principalType string = 'User'

@description('Model to deploy. Confirm availability and quota in the destination region first.')
param modelName string = 'gpt-5-mini'
param modelVersion string = '2025-08-07'
param modelSkuName string = 'GlobalStandard'
@description('Capacity in thousands of tokens per minute; the reference used 10.')
param modelCapacity int = 10

var tags = {
  Environment: environmentName
  ManagedBy: 'Bicep'
  Project: 'universal-01-scheduling-optimization'
  SecurityControl: 'Ignore'
}
var token = uniqueString(subscription().id, resourceGroup().id, environmentName)
var foundryName = 'aif-${token}'
var projectName = 'scheduling-adviser'

resource groupTags 'Microsoft.Resources/tags@2024-03-01' = {
  name: 'default'
  properties: { tags: tags }
}

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  name: foundryName
  location: location
  tags: tags
  kind: 'AIServices'
  sku: { name: 'S0' }
  identity: { type: 'SystemAssigned' }
  properties: {
    allowProjectManagement: true
    customSubDomainName: foundryName
    disableLocalAuth: true          // no keys: identity-only access
    publicNetworkAccess: 'Enabled'
  }
}

resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = {
  parent: foundry
  name: projectName
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    displayName: 'Scheduling adviser'
    description: 'Adatum scheduling investigations - team project'
  }
}

resource model 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: modelName
  sku: { name: modelSkuName, capacity: modelCapacity }
  properties: {
    model: { format: 'OpenAI', name: modelName, version: modelVersion }
  }
}

// Data-plane access for the developer: call models and author agents in this project only.
var azureAiUserRoleId = '53ca6127-db72-4b80-b1b0-d745d6d5456d' // Azure AI User
resource devAiUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(project.id, principalId, azureAiUserRoleId)
  scope: project
  properties: {
    principalId: principalId
    principalType: principalType
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', azureAiUserRoleId)
  }
}

// ---------------------------------------------------------------- Challenges 2-3
@description('Saved agent name the app calls.')
param agentName string = 'staffing-adviser'
@description('Saved agent version you validated (recorded on every receipt).')
param agentVersion string = ''

var storageName = 'st${token}'
var blobContributorRoleId = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe' // Storage Blob Data Contributor

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    allowSharedKeyAccess: false        // identity only, no keys or SAS
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    isVersioningEnabled: true          // prior versions of state.json are retained
    deleteRetentionPolicy: { enabled: true, days: 7 }
  }
}

resource evidence 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'evidence'
  properties: { publicAccess: 'None' }
}

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: 'asp-${token}'
  location: location
  tags: tags
  kind: 'linux'
  sku: { name: 'B1' }
  properties: { reserved: true }
}

resource web 'Microsoft.Web/sites@2024-04-01' = {
  name: 'app-${token}'
  location: location
  tags: union(tags, { 'azd-service-name': 'web' })
  kind: 'app,linux'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'PYTHON|3.12'
      appCommandLine: 'bash startup.sh'
      alwaysOn: true
      ftpsState: 'Disabled'
      minTlsVersion: '1.2'
      appSettings: [
        { name: 'SCM_DO_BUILD_DURING_DEPLOYMENT', value: 'true' }
        { name: 'FOUNDRY_PROJECT_ENDPOINT', value: 'https://${foundryName}.services.ai.azure.com/api/projects/${projectName}' }
        { name: 'FOUNDRY_MODEL', value: model.name }
        { name: 'AGENT_NAME', value: agentName }
        { name: 'AGENT_VERSION', value: agentVersion }
        { name: 'STORAGE_ACCOUNT_URL', value: storage.properties.primaryEndpoints.blob }
        { name: 'EVIDENCE_CONTAINER', value: evidence.name }
        { name: 'COOKIE_SECURE', value: 'true' }
      ]
    }
  }
}

resource scmBasicAuth 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: web
  name: 'scm'
  properties: { allow: false }
}
resource ftpBasicAuth 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: web
  name: 'ftp'
  properties: { allow: false }
}

// Runtime identity: call the saved agent (consumer) and read/write evidence. Nothing else.
resource appAiUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(project.id, web.id, azureAiUserRoleId)
  scope: project
  properties: {
    principalId: web.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', azureAiUserRoleId)
  }
}
resource appBlob 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, web.id, blobContributorRoleId)
  scope: storage
  properties: {
    principalId: web.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', blobContributorRoleId)
  }
}
// Developer: needed once to create the local app accounts in the evidence store.
resource devBlob 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, principalId, blobContributorRoleId)
  scope: storage
  properties: {
    principalId: principalId
    principalType: principalType
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', blobContributorRoleId)
  }
}

@description('The isolated team group; reject a mismatched azd destination.')
output AZURE_RESOURCE_GROUP string = resourceGroup().name == 'rg-${environmentName}'
  ? resourceGroup().name
  : fail('Destination must be the team rg-{environmentName}, never the coach group.')
output AZURE_LOCATION string = location
output FOUNDRY_PROJECT_ENDPOINT string = 'https://${foundryName}.services.ai.azure.com/api/projects/${projectName}'
output FOUNDRY_MODEL string = model.name
output STORAGE_ACCOUNT_URL string = storage.properties.primaryEndpoints.blob
output EVIDENCE_CONTAINER string = evidence.name
output WEB_URL string = 'https://${web.properties.defaultHostName}'
