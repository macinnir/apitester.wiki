```
## Usage 

Below are examples of tests and helper functions you can create to test all the things. 

Note that models and request/response types (included at `{myproject}/models` and `{myproject}/utils`) need to be provided. 

```go
package apitests

import (
	"encoding/json"
    "fmt"
    
    // Pull in models/utils from your existing project
    "{myproject}/models"
	"{myproject}/utils"
    
	"net/http"
	"testing"


	"github.com/stretchr/testify/assert"
    "github.com/stretchr/testify/require"
    
    "github.com/macinnir/apitester"
)

const url = "http://localhost:8091/api/v1"

var at *apitester.APITest

// At singleton to pass around 
func At(t *testing.T) *apitester.APITest {
	if at == nil {
		at = apitester.NewAPITest(t, url, apitester.LogLevelWarn)
	}

	return at
}

func createAccount(t *testing.T, profile *apitester.UserProfile) {

	username := fmt.Sprintf("%s_%s", profile.Name, apitester.RandString(10))
	At(t).Notef("%s: Creating account", username)
	responseBody, statusCode := profile.Requests.Post(
		"account",
		map[string]interface{}{
			"Username": profile.SetString("username", username),
			"Password": profile.SetString("password", apitester.RandString(10)),
			"Email":    profile.SetString("email", apitester.RandEmail(profile.Name, 10)),
		},
		false,
	)

	assert.Equal(t, http.StatusOK, statusCode)
	result := &models.User{}
	json.Unmarshal(responseBody, result)
	profile.SetInt("accountID", result.AccountID)
	profile.SetInt("userID", result.UserID)
	require.NotEqual(t, int64(0), result.AccountID, "AccountID should not be zero")
	require.NotEqual(t, int64(0), result.UserID, "UserID should not be zero")
	require.Equal(t, int64(1), result.Level)
}

func authShouldReturnNonce(t *testing.T, profile *apitester.UserProfile) {

	at.Notef("%s: Starting auth", profile.GetString("username"))
	response, status := profile.Requests.Post(
		"auth",
		map[string]interface{}{
			"username":   profile.GetString("username"),
			"password":   profile.GetString("password"),
			"grant_type": "password",
		},
		false,
	)

	assert.Equal(t, http.StatusOK, status)

	token := map[string]string{}
	json.Unmarshal(response, &token)

	assert.Equal(t, 64, len(token["token"]))

	profile.SetString("authNonce", token["token"])
}

func verifyWithNonce(t *testing.T, profile *apitester.UserProfile) {

	at.Notef("%s: Verify login with nonce", profile.GetString("username"))
	// at.StartSubStory("Verify login with Nonce")
	response, status := profile.Requests.Get(
		fmt.Sprintf("auth?token=%s", profile.GetString("authNonce")),
		false,
	)

	assert.Equal(t, http.StatusOK, status)

	jwt := &utils.JWTResponse{}
	json.Unmarshal(response, jwt)

	profile.SetString(apitester.AuthKey, "Bearer "+jwt.AccessToken)
	// SetProfileString()
	profile.SetString(apitester.RefreshTokenKey, jwt.RefreshToken)

	// at.FinishSubStory()
}

func getAccount(t *testing.T, profile *apitester.UserProfile) {

	at.Notef("%s: Getting account", profile.GetString("username"))
	response, status := profile.Requests.Get("/account", true)

	assert.Equal(t, http.StatusOK, status)
	account := &models.Account{}
	json.Unmarshal(response, account)

	assert.Equal(t, int64(3), account.AccountUsersAllowed, "Upon account creation, an account should be allowed to create 3 users (including themself)")
	assert.Equal(t, int64(1), account.AccountUsersUsed, "Upon account creation, an account should have 1 accountUserUsed (themself)")
}

func getIdentity(t *testing.T, profile *apitester.UserProfile) {

	at.Notef("%s: Getting identity", profile.GetString("username"))
	responseBody, statusCode := profile.Requests.Get(
		"identity",
		true,
	)

	user := &models.User{}
	json.Unmarshal(responseBody, user)

	assert.Equal(t, http.StatusOK, statusCode, "StatusCode should be 200")
	assert.Equal(t, profile.GetString("username"), user.Username, "Username should be equal")
	assert.Equal(t, profile.GetInt("accountID"), user.AccountID, "AccountID should be equal")
	profile.SetInt("userID", user.UserID)
}

func doLogin(t *testing.T, profile *apitester.UserProfile) {
	authShouldReturnNonce(t, profile)
	verifyWithNonce(t, profile)
}

func createProfileWithLogin(profileName string, t *testing.T) (profile *apitester.UserProfile, e error) {

	profile, e = At(t).NewProfile(profileName)

	if e != nil {
		return
	}

	createAccount(t, profile)
	doLogin(t, profile)
	getIdentity(t, profile)
	getAccount(t, profile)

	return
}

func createChild(profileName string, childProfileName string, t *testing.T) {
	user, _ := at.GetProfile(profileName)
	child, _ := at.NewProfile(childProfileName)

	childUsername := fmt.Sprintf("%s_%s", childProfileName, apitester.RandString(20))

	at.Notef("%s: Create child", childUsername)

	response, status := user.Requests.Post("users",
		map[string]string{
			"Username": child.SetString("username", childUsername),
			"NickName": child.SetString("nickname", apitester.RandString(20)),
			"Password": child.SetString("password", apitester.RandString(20)),
			"Email":    child.SetString("email", apitester.RandEmail("child1", 10)),
		},
		true,
	)

	require.Equal(t, http.StatusOK, status)
	newChild := &models.UserSummary{}
	json.Unmarshal(response, newChild)
	assert.Equal(t, child.GetString("username"), newChild.Username)
	child.SetInt("userID", newChild.UserID)
	child.SetInt("accountID", newChild.AccountID)
	child.SetInt("chatGroupID", newChild.ChatGroupID)

}


func TestAccountCreationAndAuthentication(t *testing.T) {

	At(t).Start("Account Creation and Authentication")

	at.Parallel("Doing authentication in parallel", func() {
		createProfileWithLogin("user1", t)
	}, func() {
		createProfileWithLogin("user2", t)
	}, func() {
		createProfileWithLogin("user3", t)
	})

	at.Finish()
}

func TestUserLoginWithBadPassword_ShouldFail(t *testing.T) {

	profile, _ := at.GetProfile("user2")

	at.Notef("%s: Starting auth", profile.GetString("username"))
	response, status := profile.Requests.Post(
		"auth",
		map[string]interface{}{
			"username":   profile.GetString("username"),
			"password":   "someBadPassword",
			"grant_type": "password",
		},
		false,
	)

	assert.Equal(t, http.StatusBadRequest, status)

	errorResponse := &utils.ErrorResponse{}
	json.Unmarshal(response, errorResponse)

	assert.Equal(t, "Invalid password", errorResponse.Detail)
}

////
// Children
////
func TestCreateChild_ShouldSucceed(t *testing.T) {
	at.Start("Children")

	createChild("user1", "child1", t)

	user1, _ := at.GetProfile("user1")

	response, status := user1.Requests.Get("/account", true)

	assert.Equal(t, http.StatusOK, status)

	account := &models.Account{}
	json.Unmarshal(response, account)

	assert.Equal(t, int64(2), account.AccountUsersUsed, "After creating a child, AccountUsersUsed should be 2")
	at.Finish()
}

func TestUpdateChildPassword_ShouldSucceed(t *testing.T) {
	At(t).Start("Children")

	parent, _ := createProfileWithLogin("parentOfChildPassword", t)

	createChild("parentOfChildPassword", "childPassword", t)

	child, _ := At(t).GetProfile("childPassword")

	_, status := parent.Requests.PutDebug(
		fmt.Sprintf("/users/%d/password", child.GetInt("userID")),
		map[string]interface{}{
			"Password": "testPassword123",
		},
		true,
	)

	require.Equal(t, http.StatusOK, status)

	at.Finish()
}

func TestCreateChild_ShouldFailIfEmailIsNotUnique(t *testing.T) {
	at.Start("Child validation: Email must be unique")
	user1, _ := at.GetProfile("user1")
	child1, _ := at.GetProfile("child1")

	_, status := user1.Requests.Post(
		"users",
		map[string]interface{}{
			"Email":    child1.GetString("email"),
			"Username": apitester.RandString(20),
			"Password": apitester.RandString(20),
			"NickName": apitester.RandString(20),
		},
		true,
	)

	assert.Equal(t, http.StatusBadRequest, status)
	at.Finish()
}

func TestCreateChild_ShouldFailIfUsernameIsNotUnique(t *testing.T) {
	at.Start("Child validation: child username must be unique")
	user1, _ := at.GetProfile("user1")
	child1, _ := at.GetProfile("child1")

	_, status := user1.Requests.Post(
		"users",
		map[string]interface{}{
			"Username": child1.GetString("username"),
			"Email":    apitester.RandString(20),
			"Password": apitester.RandString(20),
			"NickName": apitester.RandString(20),
		},
		true,
	)

	assert.Equal(t, http.StatusBadRequest, status)
	at.Finish()
}

func TestCreateChild_ShouldFailIfReachedMax(t *testing.T) {
	at.Start("Limit on number of children")
	user1, _ := at.GetProfile("user1")
	child2, _ := at.NewProfile("child2")

	response, status := user1.Requests.Post(
		"users",
		map[string]interface{}{
			"Username": child2.SetString("username", fmt.Sprintf("child2_%s", apitester.RandString(20))),
			"NickName": child2.SetString("nickname", apitester.RandString(20)),
			"Password": child2.SetString("password", apitester.RandString(20)),
			"Email":    child2.SetString("email", apitester.RandEmail("child2", 10)),
		},
		true,
	)

	assert.Equal(t, http.StatusOK, status)

	child2User := &models.User{}
	json.Unmarshal(response, child2User)

	child2.SetInt("userID", child2User.UserID)
	child2.SetInt("accountID", child2User.AccountID)

	response, status = user1.Requests.Post(
		"users",
		map[string]interface{}{
			"Username": fmt.Sprintf("child3_%s", apitester.RandString(20)),
			"NickName": apitester.RandString(20),
			"Password": apitester.RandString(20),
			"Email":    apitester.RandString(40),
		},
		true,
	)

	assert.Equal(t, http.StatusBadRequest, status)
	// assert.Equal(t, []byte{}, response)
	at.Finish()
}

func TestCreateJobForChild(t *testing.T) {

	at.Start("Create job for child")
	defer at.Finish()

	user1, _ := at.GetProfile("user1")
	child1, _ := at.GetProfile("child1")

	doLogin(t, child1)

	response, status := user1.Requests.Post(
		"jobs",
		map[string]interface{}{
			"Title":      child1.SetString("job1Title", apitester.RandString(20)),
			"Points":     child1.SetInt("job1Points", apitester.RandInt(1000)),
			"XP":         child1.SetInt("job1XP", apitester.RandInt(1000)),
			"AssignedTo": child1.GetInt("userID"),
		},
		true,
	)

	assert.Equal(t, http.StatusOK, status)
	childJob := &models.Job{}
	json.Unmarshal(response, childJob)

	assert.Equal(t, child1.GetInt("userID"), childJob.AssignedTo)
	child1.SetInt("job1ID", childJob.JobID)

	at.Start("Child can complete their own job")
	defer at.Finish()

	response, status = child1.Requests.Post(
		"jobLogs",
		map[string]interface{}{
			"JobID":       child1.GetInt("job1ID"),
			"IsCompleted": 1,
			"TargetDate":  "2019-01-01",
		},
		true,
	)

	assert.Equal(t, http.StatusOK, status)

	jobLog := &models.JobLog{}
	json.Unmarshal(response, jobLog)
	assert.Equal(t, child1.GetInt("job1ID"), jobLog.JobID)
	assert.NotEqual(t, 0, jobLog.JobLogID)

	// Check the points received
	response, status = child1.Requests.Get(
		"identity",
		true,
	)

	user := &models.User{}
	json.Unmarshal(response, user)

	assert.Equal(t, http.StatusOK, status, "StatusCode should be 200")
	assert.Equal(t, child1.GetInt("job1Points"), user.Points)
	assert.Equal(t, child1.GetInt("job1XP"), user.XP)
	assert.Equal(t, int64(1), user.JobsCompleted)

	// Check the job logs for today
	response, status = child1.Requests.Get("jobLogs?dateFrom=2019-01-01&dateTo=2019-01-01", true)
	require.Equal(t, http.StatusOK, status)

	jobLogs := []*models.JobLog{}
	json.Unmarshal(response, &jobLogs)

	require.True(t, len(jobLogs) > 0, "Must return more than zero job logs")
	assert.Equal(t, child1.GetInt("job1ID"), jobLogs[0].JobID)
	assert.Equal(t, int64(1), jobLogs[0].IsApproved)
	assert.Equal(t, int64(1), jobLogs[0].IsCompleted)
	assert.Equal(t, child1.GetInt("job1Points"), jobLogs[0].PointsEarned)
}

func TestLoginAsChild_ShouldSucceed(t *testing.T) {
	at.Start("Child can login")
	child1, _ := at.GetProfile("child1")
	authShouldReturnNonce(t, child1)
	verifyWithNonce(t, child1)
	getIdentity(t, child1)

	child2, _ := at.GetProfile("child2")
	authShouldReturnNonce(t, child2)
	verifyWithNonce(t, child2)
	getIdentity(t, child2)
	at.Finish()
	at.Finish()
}

func TestCreateChildChatGroup(t *testing.T) {
	at.Start("Chat")
	at.Start("Child chat group")

	createProfileWithLogin("user4", t)
	createChild("user4", "user4child1", t)

	profile, _ := at.GetProfile("user4")
	child, _ := at.GetProfile("user4child1")

	response, status := profile.Requests.Get(
		fmt.Sprintf("chats/%d", child.GetInt("chatGroupID")),
		true,
	)

	require.Equal(t, http.StatusOK, status)

	messages := []*models.ChatMessage{}

	json.Unmarshal(response, messages)
	assert.Equal(t, 0, len(messages))

	at.Finish()
}

func TestChatGroupCreateMessage(t *testing.T) {
	at.Start("Create message")

	profile, _ := at.GetProfile("user4")
	child, _ := at.GetProfile("user4child1")

	response, status := profile.Requests.Post(
		fmt.Sprintf("chats/%d/messages", child.GetInt("chatGroupID")),
		map[string]interface{}{
			"Body": "Test chat message",
		},
		true,
	)

	require.Equal(t, http.StatusOK, status)

	message := &models.ChatMessage{}

	json.Unmarshal(response, message)
	assert.True(t, message.ChatMessageID > 0)
	assert.Equal(t, child.GetInt("chatGroupID"), message.ChatGroupID)

	at.Finish()
}
```

```